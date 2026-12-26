package ir.sahabino.pcapanalyzer.extract;

import java.util.List;

import jakarta.persistence.PersistenceException;

import org.hibernate.SessionFactory;

import ir.sahabino.pcapanalyzer.StorageException;
import ir.sahabino.pcapanalyzer.database.ApplicationEntity;
import ir.sahabino.pcapanalyzer.database.NetworkMetricsEntity;

/** Reads the database state needed to select captures. */
public final class PostgresInputs {

    private final SessionFactory database;

    public PostgresInputs(SessionFactory database) {
        this.database = database;
    }

    public List<Application> networkAnalysisEnabledApplications() {
        try {
            return database.fromSession(session -> {
                var builder = session.getCriteriaBuilder();
                var query = builder.createQuery(ApplicationEntity.class);
                var application = query.from(ApplicationEntity.class);
                query.select(application)
                        .where(builder.isTrue(application.get("networkAnalysisEnabled")))
                        .orderBy(builder.asc(application.get("id")));
                return session.createQuery(query).getResultList().stream()
                        .map(entity -> new Application(entity.id(), entity.title(), entity.packageName()))
                        .toList();
            });
        } catch (PersistenceException exception) {
            throw new StorageException("cannot load applications enabled for network analysis", exception);
        }
    }

    public boolean alreadyAnalyzed(String pcapHash) {
        try {
            return database.fromSession(session ->
                    session.bySimpleNaturalId(NetworkMetricsEntity.class).load(pcapHash) != null);
        } catch (PersistenceException exception) {
            throw new StorageException("cannot check whether capture " + pcapHash + " was analyzed", exception);
        }
    }
}
