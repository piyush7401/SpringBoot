package com.deepnetworkforensics.pcap_analyzer.controller;

import com.deepnetworkforensics.pcap_analyzer.model.HttpTransaction;
import com.deepnetworkforensics.pcap_analyzer.model.SecurityReport;
import com.deepnetworkforensics.pcap_analyzer.service.HttpAnalysisService;
import com.deepnetworkforensics.pcap_analyzer.service.pipeline.SecurityPipelineService;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.multipart.MultipartFile;

import java.util.List;

@RestController
@RequestMapping("/http_security")
public class HttpSecurityController {

    @Autowired
    private HttpAnalysisService httpAnalysisService;

    @Autowired
    private SecurityPipelineService pipelineService;

    @PostMapping("/analyze")
    public SecurityReport analyzeHttpSecurity(
            @RequestParam("type") String type,
            @RequestParam("file") MultipartFile file
     ) throws Exception {

        if (!"http_security".equalsIgnoreCase(type)) {
            throw new IllegalArgumentException("Unsupported analysis type for this endpoint: " + type);
        }
        // Extract HTTP transactions from the PCAP
        List<HttpTransaction> transactions = httpAnalysisService.extractHttpTransactions(file);

        // Run security pipeline checks dynamically
        return pipelineService.runChecks("http", transactions);
    }
}