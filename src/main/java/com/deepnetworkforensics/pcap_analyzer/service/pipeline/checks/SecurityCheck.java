package com.deepnetworkforensics.pcap_analyzer.service.pipeline.checks;

import com.deepnetworkforensics.pcap_analyzer.model.SecurityCheckResult;

public interface SecurityCheck<T> {
    String getName();
    SecurityCheckResult run(T data);
}