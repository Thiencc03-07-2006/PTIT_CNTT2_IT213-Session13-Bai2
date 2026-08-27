package com.res.session13_b2;

import java.util.regex.Matcher;
import java.util.regex.Pattern;

public record LogIncidentDTO(
        String timestamp,
        String serviceName,
        String hubCode,
        String trackingCode,
        String maskedCustomer,
        String errorMessage
) {
    // Regex kiểm tra mã vận đơn chuẩn: RK-\\d{4}-\\d{3}
    private static final Pattern TRACKING_PATTERN = Pattern.compile("RK-\\d{4}-\\d{3}");

    public static LogIncidentDTO parseAndMask(String rawLogLine) {
        // Ví dụ log: [2026-08-21 08:30:15] ERROR [sorting-hub-hn] - Delivery delayed! Tracking: RK-2026-001, Hub: HN-01, Reason: Vehicle breakdown, Customer: Nguyen Van An (Phone: 0912345678)

        // Bóc tách cơ bản bằng Regex hoặc String manipulation
        try {
            String timestamp = rawLogLine.substring(rawLogLine.indexOf("[") + 1, rawLogLine.indexOf("]"));

            String subAfterTime = rawLogLine.substring(rawLogLine.indexOf("]") + 2);
            String level = subAfterTime.substring(0, subAfterTime.indexOf(" "));

            String serviceName = subAfterTime.substring(subAfterTime.indexOf("[") + 1, subAfterTime.indexOf("]"));
            String details = subAfterTime.substring(subAfterTime.indexOf("-") + 2);

            // Tách các trường thông tin
            String trackingCode = extractValue(details, "Tracking: ([^,]+)");
            String hubCode = extractValue(details, "Hub: ([^,]+)");

            // Lấy phần lỗi (Reason hoặc nội dung trước Customer)
            String errorMessage = "Delivery delayed / Error";
            if (details.contains("Reason:")) {
                errorMessage = extractValue(details, "Reason: ([^,]+)");
            } else if (details.contains("Amount:")) {
                errorMessage = "COD settlement failed, Amount: " + extractValue(details, "Amount: ([^,]+)");
            }

            // Bóc tách và xử lý PII Customer (Họ tên + Số điện thoại)
            String customerRaw = extractCustomer(rawLogLine);
            String maskedCustomer = maskCustomerInfo(customerRaw);

            // Kiểm tra tính hợp lệ của mã vận đơn
            if (trackingCode == null || !TRACKING_PATTERN.matcher(trackingCode).matches()) {
                throw new IllegalArgumentException("Mã vận đơn không đúng định dạng chuẩn!");
            }

            return new LogIncidentDTO(timestamp, serviceName, hubCode, trackingCode, maskedCustomer, errorMessage);
        } catch (Exception e) {
            throw new IllegalArgumentException("Không thể bóc tách dòng log cấu trúc: " + rawLogLine, e);
        }
    }

    private static String extractValue(String text, String regex) {
        Pattern pattern = Pattern.compile(regex);
        Matcher matcher = pattern.matcher(text);
        if (matcher.find()) {
            return matcher.group(1).trim();
        }
        return "";
    }

    private static String extractCustomer(String line) {
        // Trích xuất đoạn chứa tên và số điện thoại, ví dụ: Nguyen Van An (Phone: 0912345678) hoặc Tran Thi Binh (0987654321)
        int idx = line.indexOf("Customer: ");
        if (idx != -1) {
            return line.substring(idx + 10).trim();
        }
        return "";
    }

    // Logic PII Masking yêu cầu: Ẩn 4 số giữa SĐT (091****678) và viết tắt họ tên (N*** A***)
    public static String maskCustomerInfo(String customerRaw) {
        if (customerRaw == null || customerRaw.isEmpty()) return "";

        // Tách số điện thoại trong ngoặc
        String phoneMasked = customerRaw;
        Pattern phonePat = Pattern.compile("0\\d{9}");
        Matcher phoneMatcher = phonePat.matcher(customerRaw);
        if (phoneMatcher.find()) {
            String phone = phoneMatcher.group(0);
            // Ẩn 4 số giữa: 0912345678 -> 091****678
            String maskedPhone = phone.substring(0, 3) + "****" + phone.substring(7);
            phoneMasked = customerRaw.replace(phone, maskedPhone);
        }

        // Xử lý viết tắt tên (Ví dụ: Nguyen Van An -> N*** A***)
        // Lấy phần tên đứng trước dấu ngoặc chứa SĐT
        int bracketIdx = phoneMasked.indexOf("(");
        if (bracketIdx != -1) {
            String namePart = phoneMasked.substring(0, bracketIdx).trim();
            String[] words = namePart.split("\\s+");
            StringBuilder maskedName = new StringBuilder();
            for (String word : words) {
                if (!word.isEmpty()) {
                    maskedName.append(word.charAt(0)).append("*** ");
                }
            }
            return maskedName.toString().trim() + " " + phoneMasked.substring(bracketIdx);
        }

        return phoneMasked;
    }
}