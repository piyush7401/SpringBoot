package com.deepnetworkforensics.pcap_analyzer.util;

import org.apache.commons.io.FileUtils;
import org.springframework.stereotype.Component;
import org.springframework.web.multipart.MultipartFile;

import java.io.File;
import java.io.IOException;

@Component
public class FileStorageUtil {
    private static final String[] ALLOWED_EXTENSIONS = { ".pcap", ".pcapng" };

    /**
     * Save uploaded PCAP or PCAPNG file to a temporary location.
     *
     * @param file Uploaded multipart file
     * @return Temporary file reference
     * @throws IOException if file type invalid or cannot be written
     */
    public File saveTempFile(MultipartFile file) throws IOException {
        if (file.isEmpty()) {
            throw new IOException("Uploaded file is empty");
        }

        String originalFilename = file.getOriginalFilename();
        if (originalFilename == null || !isValidExtension(originalFilename)) {
            throw new IOException("Unsupported file type. Only .pcap or .pcapng allowed");
        }

        String extension = originalFilename.substring(originalFilename.lastIndexOf('.'));
        File tempFile = File.createTempFile("upload-", extension);

        FileUtils.copyInputStreamToFile(file.getInputStream(), tempFile);

        return tempFile;
    }

    /**
     * Safely delete temporary file.
     */
    public void deleteTempFile(File file) {
        if (file != null) {
            FileUtils.deleteQuietly(file);
        }
    }

    /**
     * Check if file has allowed extension.
     */
    private boolean isValidExtension(String filename) {
        String lower = filename.toLowerCase();
        for (String ext : ALLOWED_EXTENSIONS) {
            if (lower.endsWith(ext)) {
                return true;
            }
        }
        return false;
    }
}
