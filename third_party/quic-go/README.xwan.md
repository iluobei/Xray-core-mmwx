# QUIC DATAGRAM buffer management

Runtime sources of `github.com/apernet/quic-go@v0.65.1-0.20261109005002-2895f039137a`, including the upstream license.
This snapshot excludes examples, tools, integration tests and fixtures. The DATAGRAM
parser tests are retained. See the project-specific queue and buffer tests here.

The parser borrows the packet only during synchronous frame handling. The receive
queue makes one owned copy and lets a connection opt in to a buffer allocator.
The sender retains its own copy until serialization. Only an acknowledged
single DATAGRAM can return its descriptor and frame list to the pool. Payload
ownership and descriptor lifetime are independent. Mixed and lost packets
are left to the garbage collector.

The ACK handler only collects packet lists for extended congestion controllers.
The basic socket reader accepts an optional ReadFromQUIC method for immutable
peer addresses. Wrapped sockets keep their usual read path. No wire changes.

XWAN servers call EnableDatagramBatching on their connection. On sockets with
GSO support, equal-sized packets of at least 1024 bytes can share a write even
below the path MTU. The packer still uses the full path MTU. A shorter segment
ends the batch, a larger one starts the next batch. Pacing, ECN changes and low
queue space still end a batch without waiting. Other connections keep the
original batching policy. A history that has sent a recyclable DATAGRAM
can compact its retired prefix at append time. Removal does not move live
entries while the ACK handler is iterating over the history.

DatagramReceiveBacklog samples the packet and DATAGRAM receive queues without
nesting their locks. XWAN consults the estimate only when its receive budget
stays exhausted across two idle checks. A delayed consumer can still have
queued frames, so it is unsafe to discard the entire outstanding count.

Use the same module replacement in any consuming Go main module. To update, compare
against the pinned module with `go mod download -json github.com/apernet/quic-go@v0.65.1-0.20261109005002-2895f039137a`
and reapply the DATAGRAM, ACK and socket changes. Run the tests from the parent module with
`go test -race github.com/apernet/quic-go github.com/apernet/quic-go/internal/wire github.com/apernet/quic-go/internal/ackhandler`.
