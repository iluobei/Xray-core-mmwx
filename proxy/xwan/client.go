package xwan

import (
	"context"
	proxymanout "github.com/xtls/xray-core/app/proxyman/outbound"

	"github.com/xtls/xray-core/app/policy"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/signal"
	"github.com/xtls/xray-core/common/task"
	core "github.com/xtls/xray-core/core/runtime"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
	"github.com/xtls/xray-core/transport/internet/xwan"
	engine "github.com/xtls/xray-core/transport/internet/xwan/engine"
)

// Client 是 xwan 出站。
type Client struct {
	parent        *proxymanout.Handler
	server        *protocol.ServerSpec
	policyManager *policy.Instance
}

func NewClient(ctx context.Context, config *ClientConfig) (*Client, error) {
	if err := checkTransport(ctx); err != nil {
		return nil, err
	}
	if config.Server == nil {
		return nil, errors.New("xwan: no server")
	}
	server, err := protocol.NewServerSpecFromPB(config.Server)
	if err != nil {
		return nil, errors.New("failed to get server spec").Base(err)
	}
	return &Client{
		parent:        proxymanout.FromContext(ctx),
		server:        server,
		policyManager: core.MustFromContext(ctx).Policy,
	}, nil
}

func (*Client) Name() string { return "xwan" }

func (c *Client) Process(ctx context.Context, link *buf.Link) error {
	return c.process(ctx, link, c.parent)
}

func (c *Client) process(ctx context.Context, link *buf.Link, dialer internet.Dialer) error {
	ob := session.OutboundFromContext(ctx)
	if !ob.Target.IsValid() {
		return errors.New("target not specified")
	}
	ob.Name = protocolName
	target := ob.Target

	conn, err := dialer.Dial(xwan.ContextWithTarget(ctx, target), c.server.Destination)
	if err != nil {
		return errors.New("failed to find an available destination").Base(err)
	}
	defer conn.Close()
	errors.LogInfo(ctx, "tunneling request to ", target, " via ", c.server.Destination.NetAddr())

	var newCtx context.Context
	var newCancel context.CancelFunc
	if session.TimeoutOnlyFromContext(ctx) {
		newCtx, newCancel = context.WithCancel(context.Background())
	}
	sessionPolicy := c.policyManager.ForLevel(0)
	ctx, cancel := context.WithCancel(ctx)
	timer := signal.CancelAfterInactivity(ctx, func() {
		cancel()
		if newCancel != nil {
			newCancel()
		}
	}, sessionPolicy.Timeouts.ConnectionIdle)
	if newCtx != nil {
		ctx = newCtx
	}

	var reader buf.Reader
	var writer buf.Writer
	uploaded := func() {}
	answer := func() error { return nil }
	switch inner := stat.TryUnwrapStatsConn(conn).(type) {
	case *engine.ClientConn:
		reader, writer = buf.NewReader(conn), buf.NewWriter(conn)
		uploaded = func() { inner.CloseWrite() }
		answer = inner.Answer
	case *xwan.PacketConn:
		reader = &packetReader{conn: inner.PacketConn, stats: conn}
		writer = &packetWriter{conn: inner.PacketConn, stats: conn, addr: target}
	default:
		return errors.New("xwan: not a connection of the xwan transport")
	}

	requestDone := func() error {
		defer timer.SetTimeout(sessionPolicy.Timeouts.DownlinkOnly)
		if err := buf.Copy(link.Reader, writer, buf.UpdateActivity(timer)); err != nil {
			return errors.New("failed to transfer the request").Base(err)
		}
		uploaded()
		return nil
	}
	responseDone := func() error {
		defer timer.SetTimeout(sessionPolicy.Timeouts.UplinkOnly)
		if err := answer(); err != nil {
			return err
		}
		if err := buf.Copy(reader, link.Writer, buf.UpdateActivity(timer)); err != nil {
			return errors.New("failed to transfer the response").Base(err)
		}
		return nil
	}
	if err := task.Run(ctx, requestDone, task.OnSuccess(responseDone, task.Close(link.Writer))); err != nil {
		return errors.New("connection ends").Base(err)
	}
	return nil
}
