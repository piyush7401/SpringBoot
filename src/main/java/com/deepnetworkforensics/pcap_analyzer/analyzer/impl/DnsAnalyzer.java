package com.deepnetworkforensics.pcap_analyzer.analyzer.impl;

import com.deepnetworkforensics.pcap_analyzer.analyzer.Analyzer;
import com.deepnetworkforensics.pcap_analyzer.model.DnsTransaction;
import com.deepnetworkforensics.pcap_analyzer.service.DnsAnalysisService;
import org.springframework.stereotype.Component;
import org.springframework.web.multipart.MultipartFile;

import java.util.List;

@Component("dns")
public class DnsAnalyzer implements Analyzer<List<DnsTransaction>> {

    private final DnsAnalysisService dnsService;

    public DnsAnalyzer(DnsAnalysisService dnsService) {
        this.dnsService = dnsService;
    }

    @Override
    public List<DnsTransaction> analyze(MultipartFile file) throws Exception {
        return dnsService.extractDnsTransactions(file);
    }
}
