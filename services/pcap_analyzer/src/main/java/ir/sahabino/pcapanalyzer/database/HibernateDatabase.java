package ir.sahabino.pcapanalyzer.database;

import javax.sql.DataSource;

import org.hibernate.HibernateException;
import org.hibernate.SessionFactory;
import org.hibernate.cfg.AvailableSettings;
import org.hibernate.cfg.Configuration;

import ir.sahabino.pcapanalyzer.StorageException;

public final class HibernateDatabase {

    private HibernateDatabase() {
    }

    public static SessionFactory open(DataSource dataSource) {
        Configuration configuration = new Configuration()
                .addAnnotatedClass(ApplicationEntity.class)
                .addAnnotatedClass(NetworkMetricsEntity.class)
                .setProperty(AvailableSettings.HBM2DDL_AUTO, "none");
        configuration.getProperties().put(AvailableSettings.JAKARTA_NON_JTA_DATASOURCE, dataSource);

        try {
            return configuration.buildSessionFactory();
        } catch (HibernateException exception) {
            throw new StorageException("cannot initialize Hibernate for PostgreSQL", exception);
        }
    }
}
