package com.deepnetworkforensics.pcap_analyzer.controller;

import com.deepnetworkforensics.pcap_analyzer.analyzer.AnalyzerFactory;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.multipart.MultipartFile;

@RestController
@RequestMapping("/dns")
public class DnsController {

    private final AnalyzerFactory analyzerFactory;

    public DnsController(AnalyzerFactory analyzerFactory) {
        this.analyzerFactory = analyzerFactory;
    }

    @PostMapping("/analyze")
    public ResponseEntity<?> analyzeDns(
            @RequestParam("type") String type,
            @RequestParam("file") MultipartFile file
    ) throws Exception {
        if (file == null || file.isEmpty()) {
            return ResponseEntity.badRequest().body("PCAP file required");
        }


        Object result = analyzerFactory.analyze(type, file);
        return ResponseEntity.ok(result);
    }
}
