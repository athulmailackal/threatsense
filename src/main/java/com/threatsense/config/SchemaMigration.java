package com.threatsense.config;

import jakarta.annotation.PostConstruct;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;

import javax.sql.DataSource;
import java.sql.Connection;
import java.util.List;

/**
 * Ensures MySQL enum columns created by older Hibernate versions are widened to VARCHAR(40)
 * so new enum values (e.g. ResponseAction.ACCOUNT_BANNED) can always be persisted.
 */
@Component
public class SchemaMigration {
    private static final Logger log = LoggerFactory.getLogger(SchemaMigration.class);

    private static final List<String[]> ENUM_COLUMNS = List.of(
            new String[]{"security_alerts", "response_action"},
            new String[]{"security_alerts", "severity"},
            new String[]{"security_alerts", "status"},
            new String[]{"employees", "role"},
            new String[]{"activity_logs", "type"},
            new String[]{"ban_appeals", "status"}
    );

    private final DataSource dataSource;
    private final JdbcTemplate jdbc;

    public SchemaMigration(DataSource dataSource, JdbcTemplate jdbc) {
        this.dataSource = dataSource;
        this.jdbc = jdbc;
    }

    @PostConstruct
    public void widenMysqlEnumColumns() {
        try (Connection c = dataSource.getConnection()) {
            String product = c.getMetaData().getDatabaseProductName();
            if (product == null || !product.toLowerCase().contains("mysql")) return;

            for (String[] col : ENUM_COLUMNS) {
                String table = col[0];
                String column = col[1];
                List<String> types = jdbc.queryForList(
                        "SELECT DATA_TYPE FROM INFORMATION_SCHEMA.COLUMNS "
                                + "WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ? AND COLUMN_NAME = ?",
                        String.class, table, column);
                if (!types.isEmpty() && "enum".equalsIgnoreCase(types.get(0))) {
                    jdbc.execute("ALTER TABLE " + table + " MODIFY COLUMN " + column + " VARCHAR(40)");
                    log.info("Migrated {}.{} from MySQL ENUM to VARCHAR(40)", table, column);
                }
            }
        } catch (Exception e) {
            log.warn("SchemaMigration check skipped: {}", e.getMessage());
        }
    }
}
