package com.deepnetworkforensics.pcap_analyzer.service;

import com.deepnetworkforensics.pcap_analyzer.model.HttpTransaction;
import com.deepnetworkforensics.pcap_analyzer.model.SecurityReport;
import com.deepnetworkforensics.pcap_analyzer.service.pipeline.SecurityPipelineService;
import org.springframework.stereotype.Service;
import org.springframework.web.multipart.MultipartFile;

import java.util.List;

@Service
public class HttpSecurityService {

    private final HttpAnalysisService httpAnalysisService;
    private final SecurityPipelineService pipelineService;

    public HttpSecurityService(HttpAnalysisService httpAnalysisService, SecurityPipelineService pipelineService) {
        this.httpAnalysisService = httpAnalysisService;
        this.pipelineService = pipelineService;
    }

    /**
     * Analyze HTTP transactions for security checks.
     *
     * @param file PCAP file uploaded via API
     * @return SecurityReport with all check results
     * @throws Exception if TShark fails or file cannot be processed
     */
    public SecurityReport analyzeSecurity(MultipartFile file) throws Exception {
        // Extract HTTP transactions from PCAP file
        List<HttpTransaction> transactions = httpAnalysisService.extractHttpTransactions(file);

        // Run security checks dynamically for "http" category
        return pipelineService.runChecks("http", transactions);
    }
}