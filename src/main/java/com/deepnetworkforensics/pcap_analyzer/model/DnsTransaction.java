package com.deepnetworkforensics.pcap_analyzer.model;

import lombok.Data;

@Data
public class DnsTransaction {
    private String queryName;       // e.g. www.google.com
    private String queryType;       // e.g. A, AAAA, MX, TXT
    private String responseIp;      // e.g. 142.250.182.100
    private String responseCode;    // e.g. NOERROR, NXDOMAIN
    private String sourceIp;        // source IP of query
    private String destinationIp;   // destination IP (DNS server)
}
