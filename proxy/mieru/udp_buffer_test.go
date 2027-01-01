package mieru

import "testing"

// mieru 的 UDP 传输对端成批发段(实测一批十几到上百个 1.4KB 的包),默认缓冲只装得下 12 个,
// 其余在入站读到之前被丢,上传掉到每秒几十 KB。钉住它确实要了更大的缓冲。
func TestMieruAsksForLargerUDPBuffer(t *testing.T) {
	got := new(Server).UDPConnBufferSize()
	if got < 200*1400 {
		t.Fatalf("mieru 的待读缓冲 = %d 字节,至少要放得下 200 个满载的包", got)
	}
}
