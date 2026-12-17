package com.threatsense.service;

import java.util.List;
import java.util.Optional;

/**
 * A fixed list of "company files" shown in the employee portal.
 * (A real system would read these from a document store; here they are demo data.)
 * Employees can view / download / upload / delete them, and every action is monitored.
 */
public final class FileCatalog {

    /** @param department owning department, or "All" for company-wide files */
    public record FileResource(int id, String name, String department, boolean sensitive, int sizeKb) { }

    private static final List<FileResource> FILES = List.of(
            new FileResource(1, "Employee-Handbook.pdf", "All", false, 2200),
            new FileResource(2, "Company-Policies.docx", "All", false, 800),
            new FileResource(3, "Q3-Sales-Report.xlsx", "Sales", false, 6400),
            new FileResource(4, "Customer-List.csv", "Sales", true, 12000),
            new FileResource(5, "Marketing-Plan.pptx", "Sales", false, 9000),
            new FileResource(6, "Payroll-2026.xlsx", "HR", true, 9500),
            new FileResource(7, "Employee-Records.db", "HR", true, 22000),
            new FileResource(8, "Recruitment-Plan.docx", "HR", false, 1500),
            new FileResource(9, "Source-Code-Archive.zip", "Engineering", true, 48000),
            new FileResource(10, "Architecture-Design.pdf", "Engineering", false, 5200),
            new FileResource(11, "API-Keys-Backup.txt", "Engineering", true, 40),
            new FileResource(12, "Annual-Financial-Statement.pdf", "Finance", true, 14000),
            new FileResource(13, "Budget-FY27.xlsx", "Finance", true, 7800),
            new FileResource(14, "Invoice-Archive.zip", "Finance", false, 30000)
    );

    private FileCatalog() { }

    public static List<FileResource> all() { return FILES; }

    public static Optional<FileResource> find(int id) {
        return FILES.stream().filter(f -> f.id() == id).findFirst();
    }

    public static List<FileResource> sensitiveFiles() {
        return FILES.stream().filter(FileResource::sensitive).toList();
    }

    /** Files an employee of this department normally works with (own department + company-wide). */
    public static List<FileResource> forDepartment(String department) {
        return FILES.stream()
                .filter(f -> f.department().equals(department) || f.department().equals("All"))
                .toList();
    }
}
