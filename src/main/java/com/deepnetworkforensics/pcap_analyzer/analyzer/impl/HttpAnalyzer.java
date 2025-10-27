package com.deepnetworkforensics.pcap_analyzer.analyzer.impl;

import com.deepnetworkforensics.pcap_analyzer.analyzer.Analyzer ;
import  com.deepnetworkforensics.pcap_analyzer.model.HttpTransaction ;
import  com.deepnetworkforensics.pcap_analyzer.service.HttpAnalysisService ;
import  org.springframework.stereotype.Component ;
import  org.springframework.web.multipart.MultipartFile ;

import java.util.List;

@Component("http")
public class HttpAnalyzer  implements  Analyzer<List<HttpTransaction>>{

    private  final HttpAnalysisService service ;

    public HttpAnalyzer (HttpAnalysisService service)
    {
        this.service = service ;
    }

    @Override
    public List<HttpTransaction> analyze(MultipartFile file) throws Exception{
        return service.extractHttpTransactions(file);
    }

}
