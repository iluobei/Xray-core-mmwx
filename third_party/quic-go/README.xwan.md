# QUIC DATAGRAM buffer management

Runtime sources of `github.com/apernet/quic-go@v0.61.1-0.20260806010916-184d081eef3e`, including the upstream license.
This snapshot excludes examples, tools, integration tests and fixtures. The DATAGRAM
parser tests are retained. See the project-specific queue and buffer tests here.

The parser borrows the packet only during synchronous frame handling. The receive
queue makes one owned copy and lets a connection opt in to a buffer allocator.
The sender retains its own copy until serialization. No wire changes.

Use the same module replacement in any consuming Go main module. To update, compare
against the pinned module with `go mod download -json github.com/apernet/quic-go@v0.61.1-0.20260806010916-184d081eef3e`
and reapply only the DATAGRAM changes. Run the tests from the parent module with
`go test -race github.com/apernet/quic-go github.com/apernet/quic-go/internal/wire`.
