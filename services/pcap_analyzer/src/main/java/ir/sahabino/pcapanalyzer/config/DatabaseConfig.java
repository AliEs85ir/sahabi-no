package ir.sahabino.pcapanalyzer.config;

import java.util.List;
import java.util.Objects;

import javax.sql.DataSource;

import org.postgresql.ds.PGSimpleDataSource;

/**
 * PostgreSQL settings, shared with the Python services through the same {@code POSTGRES_*} variables.
 */
public record DatabaseConfig(String host, int port, String database, String user, String password) {

    public static final String DEFAULT_HOST = "localhost";
    public static final int DEFAULT_PORT = 5432;
    public static final String DEFAULT_DATABASE = "sahabino_db";
    public static final String DEFAULT_USER = "sahabino_user";
    public static final String DEFAULT_PASSWORD = "sahabino_secret_2026";

    private static final int CONNECT_TIMEOUT_SECONDS = 10;

    public DatabaseConfig {
        requireText(host, "database.host");
        requireText(database, "database.database");
        requireText(user, "database.user");
        Objects.requireNonNull(password, "database.password must not be null");
        if (port < 1 || port > 65535) {
            throw new ConfigurationException("database.port must be between 1 and 65535, was " + port);
        }
    }

    /**
     * Returns a connection factory for this database; every call gives a fresh connection, so callers never share
     * a JDBC connection between capture analyses.
     */
    public DataSource dataSource() {
        PGSimpleDataSource dataSource = new PGSimpleDataSource();
        dataSource.setServerNames(new String[] {host});
        dataSource.setPortNumbers(new int[] {port});
        dataSource.setDatabaseName(database);
        dataSource.setUser(user);
        dataSource.setPassword(password);
        dataSource.setApplicationName("pcap_analyzer");
        dataSource.setConnectTimeout(CONNECT_TIMEOUT_SECONDS);
        dataSource.setTcpKeepAlive(true);
        return dataSource;
    }

    /**
     * Returns the settings with the password masked, for logging.
     */
    public List<String> describe() {
        return List.of("host=" + host, "port=" + port, "database=" + database, "user=" + user);
    }

    @Override
    public String toString() {
        return "DatabaseConfig[" + String.join(", ", describe()) + ", password=***]";
    }

    private static void requireText(String value, String name) {
        if (value == null || value.isBlank()) {
            throw new ConfigurationException(name + " must not be blank");
        }
    }
}
