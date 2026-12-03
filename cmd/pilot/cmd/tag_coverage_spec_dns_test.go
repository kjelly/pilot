package cmd

// The tag-coverage mapping of dns.md (see specTagMap in tag_coverage_test.go).
func init() {
	registerSpecTag(specTagMapping{spec: "dns.md", playbook: "dns-apply.yml", prefixes: []string{"dns"},
		exemptRows: map[string]string{
			"C7":  "external name resolves through the tier — end-to-end result of the forward-zone (dns-C6) and the running service (dns-C2)",
			"C12": "internal A record equals FreeIPA's answer — end-to-end result of the FreeIPA stub zone (dns-C11) plus domain-insecure in the same config",
			"C13": "FreeIPA SRV records resolve with capped TTL — result of the stub zone (dns-C11) and cache caps (dns-C10)",
			"C14": "NXDOMAIN carries FreeIPA's SOA with capped TTL — result of the stub zone (dns-C11) and cache-max-negative-ttl (dns-C10)",
			"C15": "dns_freeipa_zones record resolves — stub zones are written by the same config task as dns-C11",
			"C16": "reverse PTR resolves — the transparent local-zone and stub zone are written by the same config task as dns-C11",
			"C17": "dns_zones/dns_stub_zones name resolves — written by the same config task as dns-C11",
			"C19": "the tier host's own resolution still works — the playbook deliberately leaves the host resolver alone (dns.md §2 B9)",
			"C20": "consumers resolve through the tier — implemented by tasks/freeipa-dns-client-resolver.yml (freeipa-dns-client / internal-endpoint), not by dns-apply.yml",
		}})
}
