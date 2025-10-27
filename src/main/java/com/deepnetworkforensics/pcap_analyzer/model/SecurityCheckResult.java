package com.deepnetworkforensics.pcap_analyzer.model;

import lombok.AllArgsConstructor;
import lombok.Data;

@Data
@AllArgsConstructor
public class SecurityCheckResult {
    private String checkName;
    private String status; // PASS or FAIL
    private String details;

    // HTTP transaction metadata
    private String method;
    private String sourceIp;
    private String destinationIp;
}