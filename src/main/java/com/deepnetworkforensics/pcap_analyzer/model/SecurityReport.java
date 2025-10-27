package com.deepnetworkforensics.pcap_analyzer.model;

import lombok.AllArgsConstructor;
import lombok.Data;

import java.util.List;

@Data
@AllArgsConstructor
public class SecurityReport {
    private String category; // "http", "tls", "dns"
    private List<SecurityCheckResult> results;
}
