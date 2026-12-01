package privysigner

// Waits for every wallet being provisioned in the background to finish.
//
// The enclave itself never waits for these: that is the point of them. A test has to, for two
// reasons. One is to see what the background work did. The other is that a goroutine still
// talking to a mock server after its test has returned would report into a finished test.
// Every test client registers this as a cleanup for that second reason.
func (cli *PrivyClient) waitForBackground() {
	cli.background.Wait()
}
