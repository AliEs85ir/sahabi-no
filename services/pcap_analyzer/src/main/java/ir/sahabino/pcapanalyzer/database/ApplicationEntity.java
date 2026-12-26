package ir.sahabino.pcapanalyzer.database;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import org.hibernate.annotations.Immutable;

@Entity
@Immutable
@Table(name = "applications")
public class ApplicationEntity {

    @Id
    private int id;

    private String title;

    @Column(name = "package_name")
    private String packageName;

    @Column(name = "network_analysis_enabled")
    private Boolean networkAnalysisEnabled;

    protected ApplicationEntity() {
    }

    public int id() {
        return id;
    }

    public String title() {
        return title;
    }

    public String packageName() {
        return packageName;
    }
}
