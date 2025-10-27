package com.deepnetworkforensics.pcap_analyzer.util;

import org.springframework.stereotype.Component;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.util.ArrayList;
import java.util.List;

@Component
public class TsharkRunner {

    /**
     * Execute a full TShark command and return its output lines.
     * The fullCommand should include the TShark path and all options.
     *
     * @param fullCommand full TShark command string
     * @return list of output lines
     * @throws IOException if TShark fails or exits with non-zero code
     */
    public List<String> run(String fullCommand) throws IOException {
        List<String> commandList = parseCommand(fullCommand);

        ProcessBuilder pb = new ProcessBuilder(commandList);
        pb.redirectErrorStream(true);

        Process process = pb.start();

        List<String> output = new ArrayList<>();
        try (BufferedReader reader = new BufferedReader(
                new InputStreamReader(process.getInputStream()))) {
            String line;
            while ((line = reader.readLine()) != null) {
                output.add(line);
            }
        }

        try {
            int exitCode = process.waitFor();
            if (exitCode != 0) {
                StringBuilder sb = new StringBuilder();
                for (String line : output) {
                    sb.append(line).append("\n");
                }
                throw new IOException("TShark exited with code " + exitCode + ". Output:\n" + sb.toString());
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IOException("TShark execution interrupted", e);
        }

        return output;
    }

    /**
     * Split a command string into tokens while respecting quoted substrings.
     * Example: "tshark.exe \"-r D:/file.pcap\"" -> ["tshark.exe", "-r", "D:/file.pcap"]
     *
     * @param command full command string
     * @return list of command tokens
     */
    private List<String> parseCommand(String command) {
        List<String> tokens = new ArrayList<>();
        boolean inQuotes = false;
        StringBuilder current = new StringBuilder();

        for (char c : command.toCharArray()) {
            if (c == '"') {
                inQuotes = !inQuotes;
            } else if (c == ' ' && !inQuotes) {
                if (current.length() > 0) {
                    tokens.add(current.toString());
                    current.setLength(0);
                }
            } else {
                current.append(c);
            }
        }

        if (current.length() > 0) {
            tokens.add(current.toString());
        }

        return tokens;
    }
}