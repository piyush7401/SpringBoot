package com.deepnetworkforensics.pcap_analyzer.service;

import  com.deepnetworkforensics.pcap_analyzer.model.HttpTransaction ;
import  com.deepnetworkforensics.pcap_analyzer.util.FileStorageUtil ;
import  com.deepnetworkforensics.pcap_analyzer.util.TsharkRunner ;
import org.apache.catalina.LifecycleState;
import  org.springframework.stereotype.Service ;
import  org.springframework.web.multipart.MultipartFile ;

import java.io.File;
import java.io.IOException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;

@Service
public class HttpAnalysisService {

    private final FileStorageUtil fileStorageUtil;
    private final TsharkRunner tsharkRunner;

    public HttpAnalysisService(FileStorageUtil fileStorageUtil, TsharkRunner tsharkRunner) {
        this.fileStorageUtil = fileStorageUtil;
        this.tsharkRunner = tsharkRunner;
    }

    public List<HttpTransaction> extractHttpTransactions(MultipartFile file) throws Exception {
        File tempPcap = null;
        try {
            tempPcap = fileStorageUtil.saveTempFile(file);

            // TShark command (compatible with TShark 4.4.9)
            String commandArgs = String.join(" ",
                    "-r", "\"" + tempPcap.getAbsolutePath() + "\"",
                    "-Y", "\"http\"",
                    "-T", "fields",
                    "-e", "http.request.method",
                    "-e", "http.request.uri",
                    "-e", "http.host",
                    "-e", "http.user_agent",
                    "-e", "http.accept",
                    "-e", "http.cookie",
                    "-e", "http.file_data",
                    "-e", "http.response.code",
                    "-e", "http.content_type",
                    "-e", "http.set_cookie",
                    "-e", "ip.src",
                    "-e", "ip.dst"
            );

            String os = System.getProperty("os.name").toLowerCase(Locale.ROOT);
            String fullCommand;
            if (os.contains("win")) {
                String tsharkPath = "tshark.exe";
                fullCommand = "\"" + tsharkPath + "\" " + commandArgs;
            } else if (os.contains("linux") || os.contains("mac")) {
                fullCommand = "tshark " + commandArgs;
            } else {
                throw new IOException("Unsupported OS: " + os);
            }

            List<String> outputLines = tsharkRunner.run(fullCommand);
            List<HttpTransaction> results = new ArrayList<>();

            for (String line : outputLines) {
                if (line.trim().isEmpty()) continue;
                String[] parts = line.split("\t");

                HttpTransaction tx = new HttpTransaction();
                tx.setMethod(parts.length > 0 ? parts[0] : "");
                tx.setUri(parts.length > 1 ? parts[1] : "");
                tx.setHost(parts.length > 2 ? parts[2] : "");

                // Combine request headers
                StringBuilder requestHeaders = new StringBuilder();
                if (parts.length > 3 && !parts[3].isEmpty()) requestHeaders.append("User-Agent: ").append(parts[3]).append("\n");
                if (parts.length > 4 && !parts[4].isEmpty()) requestHeaders.append("Accept: ").append(parts[4]).append("\n");
                if (parts.length > 5 && !parts[5].isEmpty()) requestHeaders.append("Cookie: ").append(parts[5]).append("\n");
                tx.setRequestHeaders(requestHeaders.toString().trim());

                // Decode request body if available
                String rawRequestBody = parts.length > 6 ? parts[6] : "";
                String requestBody = "";
                if (!rawRequestBody.isEmpty()) {
                    try {
                        byte[] bytes = hexStringToByteArray(rawRequestBody);
                        requestBody = new String(bytes, java.nio.charset.StandardCharsets.UTF_8);
                    } catch (Exception e) {
                        requestBody = rawRequestBody; // fallback
                    }
                }
                tx.setRequestBody(requestBody);

                tx.setResponseCode(parts.length > 7 ? parts[7] : "");

                // Response headers
                StringBuilder responseHeaders = new StringBuilder();
                if (parts.length > 8 && !parts[8].isEmpty()) responseHeaders.append("Content-Type: ").append(parts[8]).append("\n");
                if (parts.length > 9 && !parts[9].isEmpty()) responseHeaders.append("Set-Cookie: ").append(parts[9]).append("\n");
                tx.setResponseHeaders(responseHeaders.toString().trim());
                tx.setResponseBody(""); // Optional: can parse http.file_data if available

                tx.setSourceIp(parts.length > 10 ? parts[10] : "");
                tx.setDestinationIp(parts.length > 11 ? parts[11] : "");

                results.add(tx);
            }

            return results;

        } finally {
            fileStorageUtil.deleteTempFile(tempPcap);
        }
    }

    private byte[] hexStringToByteArray(String s) {
        int len = s.length();
        byte[] data = new byte[len / 2];
        for (int i = 0; i < len; i += 2) {
            data[i / 2] = (byte) ((Character.digit(s.charAt(i), 16) << 4)
                    + Character.digit(s.charAt(i + 1), 16));
        }
        return data;
    }
}
