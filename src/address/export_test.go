package address

// yggtail: tests can select different process-wide networks.
func resetNetworkForTest() { networkID.Store(nil) }
