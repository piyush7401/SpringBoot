package com.deepnetworkforensics.pcap_analyzer.service.pipeline;

import com.deepnetworkforensics.pcap_analyzer.model.SecurityCheckResult;
import com.deepnetworkforensics.pcap_analyzer.model.SecurityReport;
import com.deepnetworkforensics.pcap_analyzer.service.pipeline.checks.SecurityCheck;
import org.springframework.stereotype.Service;

import java.util.*;

@Service
public class SecurityPipelineService {

    private final Map<String, List<SecurityCheck<?>>> registeredChecks = new HashMap<>();

    public SecurityPipelineService(List<SecurityCheck<?>> allChecks) {
        // Dynamically register checks by package/category
        for (SecurityCheck<?> check : allChecks) {
            String category = getCategory(check);
            registeredChecks.computeIfAbsent(category, k -> new ArrayList<>()).add(check);
        }
    }

    private String getCategory(SecurityCheck<?> check) {
        String pkg = check.getClass().getPackageName();
        if (pkg.contains(".http")) return "http";
        if (pkg.contains(".tls")) return "tls";
        if (pkg.contains(".dns")) return "dns";
        return "general";
    }

    @SuppressWarnings("unchecked")
    public <T> SecurityReport runChecks(String type, List<T> inputData) {
        List<SecurityCheck<?>> checks = registeredChecks.getOrDefault(type, Collections.emptyList());
        List<SecurityCheckResult> results = new ArrayList<>();

        for (SecurityCheck<?> genericCheck : checks) {
            SecurityCheck<T> check = (SecurityCheck<T>) genericCheck;
            for (T data : inputData) {
                results.add(check.run(data));
            }
        }

        return new SecurityReport(type, results);
    }
}