package com.deepnetworkforensics.pcap_analyzer.service.pipeline.checks.http;

import com.deepnetworkforensics.pcap_analyzer.model.HttpTransaction;
import com.deepnetworkforensics.pcap_analyzer.model.SecurityCheckResult;
import com.deepnetworkforensics.pcap_analyzer.service.pipeline.checks.SecurityCheck;
import org.springframework.stereotype.Component;

@Component
public class InsecureHeaderCheck implements SecurityCheck<HttpTransaction> {

    @Override
    public String getName() {
        return "Insecure Header Check";
    }

    @Override
    public SecurityCheckResult run(HttpTransaction txn) {
        boolean hasSecureHeaders = txn.getResponseHeaders() != null &&
                txn.getResponseHeaders().contains("Strict-Transport-Security");
        return new SecurityCheckResult(
                getName(),                                   // checkName
                hasSecureHeaders ? "PASS" : "FAIL",         // status
                hasSecureHeaders ? "Secure headers present" : "Missing Strict-Transport-Security header", // details
                txn.getMethod(),                             // HTTP method
                txn.getSourceIp(),                           // source IP
                txn.getDestinationIp()                       // destination IP
        );
    }
}