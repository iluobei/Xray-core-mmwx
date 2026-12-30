# QUIC DATAGRAM buffer management

Runtime sources of `github.com/apernet/quic-go@v0.61.1-0.20260806010916-184d081eef3e`, including the upstream license.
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

Use the same module replacement in any consuming Go main module. To update, compare
against the pinned module with `go mod download -json github.com/apernet/quic-go@v0.61.1-0.20260806010916-184d081eef3e`
and reapply the DATAGRAM, ACK and socket changes. Run the tests from the parent module with
`go test -race github.com/apernet/quic-go github.com/apernet/quic-go/internal/wire github.com/apernet/quic-go/internal/ackhandler`.
