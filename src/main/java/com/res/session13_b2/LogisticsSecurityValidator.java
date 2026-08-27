package com.res.session13_b2;

import org.springframework.stereotype.Component;

import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Arrays;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

@Component
public class LogisticsSecurityValidator {


    public static String validateSql(String rawSql){

        if (rawSql == null || rawSql.trim().isEmpty()) {
            throw new SecurityException("Câu lệnh SQL không được để trống!");
        }
        String upperSql = rawSql.trim().toUpperCase();

        if (!upperSql.startsWith("SELECT")) {
            throw new SecurityException("Vi phạm bảo mật: Chỉ chấp nhận câu lệnh SELECT!");
        }

        String[] dangerousKeys = {"DROP", "DELETE", "UPDATE", "INSERT", "ALTER", "TRUNCATE", "--", ";"};

        for (String keyword : dangerousKeys) {
            if (upperSql.contains(keyword)) {
                throw new SecurityException("Vi phạm bảo mật: Phát hiện từ khóa hoặc ký tự nguy hiểm: " + keyword);
            }
        }

        String processedSql = rawSql.trim();
        Pattern limitPattern = Pattern.compile("LIMIT\\s+(\\d+)", Pattern.CASE_INSENSITIVE);
        Matcher matcher = limitPattern.matcher(processedSql);

        if (matcher.find()) {
            int currentLimit = Integer.parseInt(matcher.group(1));
            if (currentLimit > 100) {
                processedSql = processedSql.replaceAll("(?i)LIMIT\\s+\\d+", "LIMIT 100");
            }
        } else {

            processedSql = processedSql + " LIMIT 100";
        }

        return processedSql;
    }

    public static Path sanitizeReportPath(String baseDir, String userFileName) {

        Path base = Path.of(baseDir).normalize();
        Path targetPath = base.resolve(userFileName).normalize();

        if (!targetPath.startsWith(base)) {
            throw new SecurityException("Vi phạm bảo mật Path Traversal: Đường dẫn truy cập trái phép: " + userFileName);
        }

        return targetPath;
    }


}
