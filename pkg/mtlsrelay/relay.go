package mtlsrelay

type RelayConfig struct {
	TenantID         string
	OutboundPort     int
	InboundPortsOpen int
}

func (r RelayConfig) Valid() bool {
	return r.TenantID != "" && r.OutboundPort == 443 && r.InboundPortsOpen == 0
}
