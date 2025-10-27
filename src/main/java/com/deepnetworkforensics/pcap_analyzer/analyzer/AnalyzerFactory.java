package com.deepnetworkforensics.pcap_analyzer.analyzer;


import org.springframework.context.ApplicationContext;
import org.springframework.stereotype.Component;
import org.springframework.web.multipart.MultipartFile;

@Component
public class AnalyzerFactory {
    private final ApplicationContext context;

    public AnalyzerFactory(ApplicationContext context) {
        this.context = context;
    }

    @SuppressWarnings("unchecked")
    public <T> Analyzer<T> getAnalyzer(String type) {
        return (Analyzer<T>) context.getBean(type);
    }

    public <T> T analyze(String type, MultipartFile file) throws Exception {
        Analyzer<T> analyzer = getAnalyzer(type);
        return analyzer.analyze(file);
    }
}
