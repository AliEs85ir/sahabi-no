package ir.sahabino.pcapanalyzer.config;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.yaml.snakeyaml.Yaml;

/**
 * Builds an {@link AnalyzerConfig} from a nested YAML document whose leaves can be overridden from the environment.
 *
 * <p>The document is the source of truth and carries the defaults: {@code analyzer.yaml} inside the jar, or the file
 * named by {@code CONFIG_FILE}. Environment variables win over the document so the same image can run in compose,
 * where the {@code POSTGRES_*} values are injected, without shipping a second YAML file.
 *
 * <p>Everything invalid — an unknown key, a wrong type, a bad port — fails here, at startup, with the offending
 * dotted path in the message. No part of the analysis pipeline sees an unchecked configuration.
 */
public final class ConfigLoader {

    private static final Logger logger = LoggerFactory.getLogger(ConfigLoader.class);

    /**
     * Names an external YAML document; when unset the bundled {@code analyzer.yaml} is used.
     */
    public static final String CONFIG_FILE_VARIABLE = "CONFIG_FILE";

    private static final String CAPTURE = "capture";
    private static final String DATABASE = "database";
    private static final String ANALYSIS = "analysis";
    private static final Set<String> CAPTURE_KEYS = Set.of("root", "extensions", "mark-processed");
    private static final Set<String> DATABASE_KEYS = Set.of("host", "port", "database", "user", "password");
    private static final Set<String> ANALYSIS_KEYS = Set.of("handshake-rtt-policy", "invalid-packet-policy");

    private ConfigLoader() {
    }

    /**
     * Loads the configuration from {@code CONFIG_FILE} (or the bundled document) and the process environment.
     */
    public static AnalyzerConfig load() {
        return load(System.getenv());
    }

    static AnalyzerConfig load(Map<String, String> environment) {
        Map<String, Object> document = readDocument(environment.get(CONFIG_FILE_VARIABLE));
        Section capture = section(document, CAPTURE);
        Section database = section(document, DATABASE);
        Section analysis = section(document, ANALYSIS);
        capture.rejectUnknownKeys(CAPTURE_KEYS);
        database.rejectUnknownKeys(DATABASE_KEYS);
        analysis.rejectUnknownKeys(ANALYSIS_KEYS);

        CaptureSettings captureSettings = new CaptureSettings(
                Path.of(value(environment, "PCAP_ROOT", capture, "root", CaptureSettings.DEFAULT_ROOT)),
                capture.strings("extensions", CaptureSettings.DEFAULT_EXTENSIONS),
                Boolean.parseBoolean(value(environment, "CAPTURE_MARK_PROCESSED", capture, "mark-processed", "false")));
        DatabaseConfig databaseConfig = new DatabaseConfig(
                value(environment, "POSTGRES_HOST", database, "host", DatabaseConfig.DEFAULT_HOST),
                port(value(environment, "POSTGRES_PORT", database, "port", Integer.toString(DatabaseConfig.DEFAULT_PORT))),
                value(environment, "POSTGRES_DB", database, "database", DatabaseConfig.DEFAULT_DATABASE),
                value(environment, "POSTGRES_USER", database, "user", DatabaseConfig.DEFAULT_USER),
                value(environment, "POSTGRES_PASSWORD", database, "password", DatabaseConfig.DEFAULT_PASSWORD));
        AnalysisSettings analysisSettings = new AnalysisSettings(
                policy(value(environment, "HANDSHAKE_RTT_POLICY", analysis, "handshake-rtt-policy", "FIRST_SYN"),
                        AnalysisSettings.HandshakeRttPolicy.class, "analysis.handshake-rtt-policy"),
                policy(value(environment, "INVALID_PACKET_POLICY", analysis, "invalid-packet-policy", "FAIL_CAPTURE"),
                        AnalysisSettings.InvalidPacketPolicy.class, "analysis.invalid-packet-policy"));
        return new AnalyzerConfig(captureSettings, databaseConfig, analysisSettings);
    }

    private static <T extends Enum<T>> T policy(String value, Class<T> type, String path) {
        try {
            return Enum.valueOf(type, value);
        } catch (IllegalArgumentException exception) {
            throw new ConfigurationException("invalid " + path + ": " + value, exception);
        }
    }

    private static Map<String, Object> readDocument(String externalPath) {
        if (externalPath == null || externalPath.isBlank()) {
            return readBundledDocument();
        }
        Path path = Path.of(externalPath).toAbsolutePath();
        logger.info("reading configuration from {}", path);
        try (InputStream input = Files.newInputStream(path)) {
            return parse(input, path.toString());
        } catch (IOException exception) {
            throw new ConfigurationException("cannot read configuration file " + path, exception);
        }
    }

    private static Map<String, Object> readBundledDocument() {
        String resource = "analyzer.yaml";
        try (InputStream input = ConfigLoader.class.getClassLoader().getResourceAsStream(resource)) {
            if (input == null) {
                throw new ConfigurationException("bundled " + resource + " is missing from the classpath");
            }
            logger.info("reading the bundled configuration {}", resource);
            return parse(input, resource);
        } catch (IOException exception) {
            throw new ConfigurationException("cannot read the bundled " + resource, exception);
        }
    }

    private static Map<String, Object> parse(InputStream input, String source) {
        Object document;
        try {
            document = new Yaml().load(input);
        } catch (RuntimeException exception) {
            throw new ConfigurationException("malformed YAML in " + source + ": " + exception.getMessage(), exception);
        }
        if (document == null) {
            return Map.of();
        }
        if (!(document instanceof Map<?, ?> mapping)) {
            throw new ConfigurationException(source + " must hold a mapping at the top level");
        }
        return toStringKeys(mapping, source);
    }

    private static Map<String, Object> toStringKeys(Map<?, ?> mapping, String source) {
        Map<String, Object> result = new LinkedHashMap<>();
        for (Map.Entry<?, ?> entry : mapping.entrySet()) {
            if (!(entry.getKey() instanceof String key)) {
                throw new ConfigurationException(source + " has a non-text key: " + entry.getKey());
            }
            result.put(key, entry.getValue());
        }
        return result;
    }

    private static Section section(Map<String, Object> document, String name) {
        Object value = document.get(name);
        if (value == null) {
            return new Section(name, Map.of());
        }
        if (!(value instanceof Map<?, ?> mapping)) {
            throw new ConfigurationException(name + " must be a mapping");
        }
        return new Section(name, toStringKeys(mapping, name));
    }

    private static String value(
            Map<String, String> environment, String variable, Section section, String key, String fallback) {
        String fromEnvironment = environment.get(variable);
        if (fromEnvironment != null && !fromEnvironment.isBlank()) {
            return fromEnvironment.trim();
        }
        return section.text(key, fallback);
    }

    private static int port(String rawPort) {
        try {
            return Integer.parseInt(rawPort);
        } catch (NumberFormatException exception) {
            throw new ConfigurationException("database.port is not a number: " + rawPort, exception);
        }
    }

    /**
     * One nested mapping of the document, with typed accessors that report the dotted path on any mismatch.
     */
    private static final class Section {

        private final String name;
        private final Map<String, Object> values;

        private Section(String name, Map<String, Object> values) {
            this.name = name;
            this.values = values;
        }

        private String text(String key, String fallback) {
            Object value = values.get(key);
            if (value == null) {
                return fallback;
            }
            if (value instanceof String text) {
                return text;
            }
            if (value instanceof Number || value instanceof Boolean) {
                return value.toString();
            }
            throw new ConfigurationException(path(key) + " must be a single value, was " + value);
        }

        private List<String> strings(String key, List<String> fallback) {
            Object value = values.get(key);
            if (value == null) {
                return fallback;
            }
            if (value instanceof List<?> items) {
                return items.stream()
                        .map(item -> {
                            if (item instanceof String text) {
                                return text;
                            }
                            throw new ConfigurationException(path(key) + " must list text values, found " + item);
                        })
                        .toList();
            }
            throw new ConfigurationException(path(key) + " must be a list, was " + value);
        }

        private void rejectUnknownKeys(Set<String> supported) {
            for (String key : values.keySet()) {
                if (!supported.contains(key)) {
                    throw new ConfigurationException("unknown setting " + path(key)
                            + "; supported keys are " + supported.stream().sorted().toList());
                }
            }
        }

        private String path(String key) {
            return name + "." + key;
        }
    }
}
