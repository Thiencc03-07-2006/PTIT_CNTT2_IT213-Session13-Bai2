package com.res.session13_b2;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class LogisticsSecurityValidatorTest {

    private final String BASE_DIR = "C:/data/logistics";

    @Test
    void testCase1_ValidSqlWithLimit() {
        String rawSql = "SELECT * FROM deliveries WHERE hub_code = 'HN-01'";
        String result = LogisticsSecurityValidator.validateSql(rawSql);
        assertTrue(result.endsWith("LIMIT 100"), "Phải tự động nối thêm LIMIT 100");
        System.out.println("Test Case 1 Passed -> Output: " + result);
    }

    @Test
    void testCase2_MaliciousSqlInjection() {
        String rawSql = "SELECT * FROM deliveries; DROP TABLE deliveries;";
        SecurityException exception = assertThrows(SecurityException.class, () -> {
            LogisticsSecurityValidator.validateSql(rawSql);
        });
        assertTrue(exception.getMessage().contains("Vi phạm bảo mật"));
        System.out.println("Test Case 2 Passed -> Caught exception: " + exception.getMessage());
    }

    @Test
    void testCase3_PathTraversal() {
        String maliciousPath = "../../Windows/System32/config.sys";
        SecurityException exception = assertThrows(SecurityException.class, () -> {
            LogisticsSecurityValidator.sanitizeReportPath(BASE_DIR, maliciousPath);
        });
        assertTrue(exception.getMessage().contains("Path Traversal"));
        System.out.println("Test Case 3 Passed -> Caught exception: " + exception.getMessage());
    }

    @Test
    void testCase4_PiiMasking() {
        String customerInput = "Nguyen Van An (Phone: 0912345678)";
        String masked = LogIncidentDTO.maskCustomerInfo(customerInput);

        assertEquals("N*** V*** A*** (Phone: 091****678)", masked);
        System.out.println("Test Case 4 Passed -> Masked Result: " + masked);
    }
}