# PCAP Analyzer

Spring Boot application for analyzing PCAP files (HTTP, TLS, DNS, Port Scan) and performing security checks.

## Features

- Extract HTTP transactions from PCAP files
- Security checks for HTTP headers
- TLS session analysis [TODO]
- DNS request analysis [TODO]
- Port scan detection  [TODO]]
- Extensible security pipeline

## APIs

### HTTP Analysis API

This API analyzes HTTP traffic from a PCAP/PCAPNG file and extracts HTTP transactions including request method, URI, headers, request/response body, and source/destination IPs.

### **Endpoint**
POST /api/http/analyze?type=http

### **Request Parameters**

| Parameter | Type           | Description                     |
|-----------|----------------|---------------------------------|
| file      | Multipart File | PCAP or PCAPNG file to analyze |
| type      | String         | Must be `http`                  |

### **Example cURL Request**
```
curl --location 'http://localhost:8082/api/http/analyze?type=http' \
--form 'file=@"/file_path/file_name.pcapng"'
```
### HTTP Security Analysis API

Analyzes HTTP transactions in a PCAP/PCAPNG file for potential security issues using a modular security pipeline. Checks currently included:

- Missing or insecure headers (e.g., Strict-Transport-Security)
- Insecure cookies
- Additional checks can be added in the future

### **Request Parameters**

| Parameter | Type           | Description                     |
|-----------|----------------|---------------------------------|
| file      | Multipart File | PCAP or PCAPNG file to analyze |
| type      | String         | Must be `http_security`         |

### **cURL Example**

```
curl --location 'http://localhost:8082/api/http_security/analyze?type=http_security' \
--form 'file=@"/file_path/file_name.pcapng"'
```

## **Setup**

1. Clone the repository:

```bash
  git clone https://github.com/Vaibhav5147/deep-pcap-analyzer.git
  cd pcap-analyzer
```
2. Build with Maven:

```bash
  mvn clean install
```

3. Run the Spring Boot application:

```bash
    mvn spring-boot:run
```

4. Make sure TShark/Wireshark is installed and accessible from your PATH.

## **Project Structure**

```
pcapanalyzer/
├── pom.xml
├── README.md
├── src/
│   ├── main/
│   │   ├── java/com/example/pcapanalyzer/
│   │   │
│   │   │── PcapAnalyzerApplication.java
│   │   │
│   │   │── analyzer/
│   │   │   ├── Analyzer.java
│   │   │   ├── AnalyzerFactory.java
│   │   │   └── impl/
│   │   │       ├── HttpAnalyzer.java
│   │   │       ├── TlsAnalyzer.java
│   │   │       ├── PortAnalyzer.java
│   │   │       └── DnsAnalyzer.java
│   │   │
│   │   │── controller/
│   │   │   ├── AnalyzerController.java
│   │   │   └── HttpSecurityController.java
│   │   │
│   │   │── model/
│   │   │   ├── HttpTransaction.java
│   │   │   ├── DnsTransaction.java
│   │   │   ├── PortScanResult.java
│   │   │   ├── GeoInfo.java
│   │   │   ├── SecurityCheckResult.java
│   │   │   └── SecurityReport.java
│   │   │
│   │   │── service/
│   │   │   ├── HttpAnalysisService.java
│   │   │   ├── DnsAnalysisService.java
│   │   │   ├── PortAnalysisService.java
│   │   │   ├── TlsAnalysisService.java
│   │   │   ├── HttpSecurityService.java
│   │   │   └── SecurityPipelineService.java
│   │   │       └── checks/
│   │   │           ├── SecurityCheck.java
│   │   │           └── http/
│   │   │               └── InsecureHeaderCheck.java
│   │   │
│   │   │── util/
│   │   │   ├── TsharkRunner.java
│   │   │   ├── GeoIPResolver.java
│   │   │   └── ServiceMapper.java
│   │   │
│   │   └── resources/
│   │       ├── application.yml
│   │       └── GeoLite2-City.mmdb
│   │
│   └── test/java/com/example/pcapanalyzer/
│       └── PcapAnalyzerApplicationTests.java
```