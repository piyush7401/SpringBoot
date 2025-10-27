package com.deepnetworkforensics.pcap_analyzer.model;

import lombok.Data;

@Data
public class HttpTransaction {
    private String method;            // HTTP request method: GET, POST, etc.
    private String uri;               // Request URI
    private String host;              // Request Host
    private String requestHeaders;    // Request headers: User-Agent, Accept, Cookie
    private String requestBody;       // Request body (decoded from hex if needed)
    private String responseCode;      // HTTP response code
    private String responseHeaders;   // Response headers: Content-Type, Set-Cookie
    private String responseBody;      // Response body (optional)
    private String sourceIp;          // Source IP address
    private String destinationIp;     // Destination IP address

    public void setResponseHeaders(String trim) {
    }
}



