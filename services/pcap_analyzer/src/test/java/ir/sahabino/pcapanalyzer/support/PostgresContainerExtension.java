package ir.sahabino.pcapanalyzer.support;

import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;

import org.junit.jupiter.api.extension.BeforeAllCallback;
import org.junit.jupiter.api.extension.ExtensionContext;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.utility.DockerImageName;
import org.testcontainers.utility.MountableFile;

import ir.sahabino.pcapanalyzer.config.DatabaseConfig;

/**
 * Starts one PostgreSQL container for the whole test JVM, seeded with the schema of {@code deployment/init.sql}.
 */
public final class PostgresContainerExtension implements BeforeAllCallback {

    private static final String POSTGRES_IMAGE = "docker-mirror.liara.ir/library/postgres:15-alpine";
    private static final int POSTGRES_PORT = 5432;
    private static final String DATABASE = "sahabino_test";
    private static final String USER = "sahabino";
    private static final String PASSWORD = "secret";
    private static final Path INIT_SCRIPT = Path.of("../../deployment/init.sql");

    private static PostgreSQLContainer<?> container;

    @Override
    public void beforeAll(ExtensionContext context) {
        startContainer();
    }

    /**
     * Starts the shared container on first use; later calls are no-ops.
     */
    public static synchronized void startContainer() {
        if (container == null) {
            Path initScript = INIT_SCRIPT.toAbsolutePath().normalize();
            if (!Files.isRegularFile(initScript)) {
                throw new IllegalStateException("PostgreSQL init script not found: " + initScript);
            }
            container = new PostgreSQLContainer<>(
                            DockerImageName.parse(POSTGRES_IMAGE).asCompatibleSubstituteFor("postgres"))
                    .withDatabaseName(DATABASE)
                    .withUsername(USER)
                    .withPassword(PASSWORD)
                    .withCopyFileToContainer(
                            MountableFile.forHostPath(initScript), "/docker-entrypoint-initdb.d/init.sql");
            PostgreSQLContainer<?> sharedContainer = container;
            Runtime.getRuntime().addShutdownHook(new Thread(sharedContainer::stop));
        }
        if (!container.isRunning()) {
            container.start();
        }
    }

    /**
     * Returns the connection settings of the running container.
     */
    public static DatabaseConfig config() {
        startContainer();
        return new DatabaseConfig(
                container.getHost(),
                container.getMappedPort(POSTGRES_PORT),
                container.getDatabaseName(),
                container.getUsername(),
                container.getPassword());
    }

    /**
     * Opens one JDBC connection to the container, for asserting what the store wrote.
     */
    public static Connection openConnection() throws SQLException {
        startContainer();
        return DriverManager.getConnection(
                container.getJdbcUrl(), container.getUsername(), container.getPassword());
    }

    /**
     * Wipes every table so each test starts from an empty, seed-free database.
     */
    public static void resetDatabase() throws SQLException {
        try (Connection connection = openConnection();
                Statement statement = connection.createStatement()) {
            statement.execute("TRUNCATE app_metrics, reviews, network_metrics, applications "
                    + "RESTART IDENTITY CASCADE");
        }
    }

    /**
     * Inserts one application row and returns its generated id.
     */
    public static int seedApplication(String title, String packageName, boolean networkAnalysisEnabled) throws SQLException {
        String sql = "INSERT INTO applications (title, package_name, category, network_analysis_enabled) "
                + "VALUES (?, ?, 'Games', ?) RETURNING id";
        try (Connection connection = openConnection();
                PreparedStatement statement = connection.prepareStatement(sql)) {
            statement.setString(1, title);
            statement.setString(2, packageName);
            statement.setBoolean(3, networkAnalysisEnabled);
            try (ResultSet resultSet = statement.executeQuery()) {
                resultSet.next();
                return resultSet.getInt(1);
            }
        }
    }
}
