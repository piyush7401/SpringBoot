package com.deepnetworkforensics.pcap_analyzer.service;

import com.deepnetworkforensics.pcap_analyzer.model.DnsTransaction;
import com.deepnetworkforensics.pcap_analyzer.util.FileStorageUtil;
import com.deepnetworkforensics.pcap_analyzer.util.TsharkRunner;
import org.springframework.stereotype.Service;
import org.springframework.web.multipart.MultipartFile;

import java.io.File;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

@Service
public class DnsAnalysisService {

    private final FileStorageUtil fileStorageUtil;
    private final TsharkRunner tsharkRunner;

    public DnsAnalysisService(FileStorageUtil fileStorageUtil, TsharkRunner tsharkRunner) {
        this.fileStorageUtil = fileStorageUtil;
        this.tsharkRunner = tsharkRunner;
    }

    public List<DnsTransaction> extractDnsTransactions(MultipartFile file) throws Exception {
        File tempPcap = null;
        try {
            tempPcap = fileStorageUtil.saveTempFile(file);

            // Run TShark command for DNS packets
            String commandArgs = String.join(" ",
                    "-r", "\"" + tempPcap.getAbsolutePath() + "\"",
                    "-Y", "\"dns\"",
                    "-T", "fields",
                    "-e", "dns.qry.name",
                    "-e", "dns.qry.type",
                    "-e", "dns.a",
                    "-e", "dns.resp.type",
                    "-e", "dns.flags.rcode",
                    "-e", "ip.src",
                    "-e", "ip.dst"
            );

            String os = System.getProperty("os.name").toLowerCase(Locale.ROOT);
            String fullCommand;
            if (os.contains("win")) {
                fullCommand = "\"tshark.exe\" " + commandArgs;
            } else {
                fullCommand = "tshark " + commandArgs;
            }

            List<String> outputLines = tsharkRunner.run(fullCommand);
            List<DnsTransaction> results = new ArrayList<>();

            for (String line : outputLines) {
                if (line.trim().isEmpty()) continue;
                String[] parts = line.split("\t");

                DnsTransaction tx = new DnsTransaction();
                tx.setQueryName(parts.length > 0 ? parts[0] : "");
                tx.setQueryType(parts.length > 1 ? parts[1] : "");
                tx.setResponseIp(parts.length > 2 ? parts[2] : "");
                tx.setResponseCode(parts.length > 4 ? parts[4] : "");
                tx.setSourceIp(parts.length > 5 ? parts[5] : "");
                tx.setDestinationIp(parts.length > 6 ? parts[6] : "");

                results.add(tx);
            }

            return results;

        } finally {
            fileStorageUtil.deleteTempFile(tempPcap);
        }
    }
}
