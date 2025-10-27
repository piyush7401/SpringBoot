package com.deepnetworkforensics.pcap_analyzer.analyzer;
import org.springframework.web.multipart.MultipartFile;
public interface Analyzer<T> {
    T analyze(MultipartFile file) throws Exception;
}
