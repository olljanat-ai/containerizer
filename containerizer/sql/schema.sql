-- Containerizer results database (Microsoft SQL Server 2016 or later, Azure SQL Database).
-- Idempotent: `python -m containerizer db init` runs it on every upgrade. Batches are separated by GO.
--
-- Everything lives in one dedicated schema (default "containerizer", set with Schema= in the connection
-- string or CONTAINERIZER_SQL_SCHEMA), and the roles are named after it, so the tables can share a
-- database with other applications. Nothing is created in dbo.
--
--   BusinessUnit 1-* Product 1-* Application 1-* Component                     (who owns what)
--   Application 1-* ApplicationAssessment 1-* ComponentAssessment, Finding     (one per scan)
--   ComponentAssessment 0-1 ComponentMigration                                  (migration plan, agent prompt)
--   Application 1-* SandboxCheck                                              (sandbox cluster health)
--   AuditLog: every change to BusinessUnit, Product and the mapping of Application, with who made it
--   AccessLog: who signed in to the web UI and what they looked at (optional)
--   OrgScan 1-* OrgScanRun, OrgProject, OrgRepository                        (scheduled organization scans)
--   Application 0-1 DevDatabase                                              (dev database backup for the sandbox)
--   RuleCandidate 1-* RuleEvidence: rules the learning loop learned, waiting for review (rule review)
--   SourceCredential: read-only tokens of the organizations scans may read, write tokens of output repositories
--   UserAccount 1-* RoleAssignment: roles given on the admin pages (CONTAINERIZER_ROLE_SOURCE=ui)
--
-- The scan fills Application, Component and the assessment tables. People maintain business units,
-- products and the application mapping in the admin pages of the web UI; a scan never overwrites them.
-- The appliance creates and upgrades it at start (docs/appliance.md).

IF SCHEMA_ID(N'${schema}') IS NULL EXEC(N'CREATE SCHEMA [${schema}] AUTHORIZATION dbo');
GO

IF OBJECT_ID(N'[${schema}].SchemaVersion', N'U') IS NULL
CREATE TABLE [${schema}].SchemaVersion (
    Version     int          NOT NULL CONSTRAINT PK_SchemaVersion PRIMARY KEY,
    AppliedAt   datetime2(0) NOT NULL CONSTRAINT DF_SchemaVersion_AppliedAt DEFAULT SYSUTCDATETIME()
);
GO

-- Plain-language meaning of the ratings, for people reading the tables directly.
IF OBJECT_ID(N'[${schema}].Rating', N'U') IS NULL
CREATE TABLE [${schema}].Rating (
    Rating      char(1)       NOT NULL CONSTRAINT PK_Rating PRIMARY KEY,
    Title       nvarchar(100) NOT NULL,
    Description nvarchar(400) NOT NULL,
    SortOrder   tinyint       NOT NULL
);
GO

IF OBJECT_ID(N'[${schema}].BusinessUnit', N'U') IS NULL
CREATE TABLE [${schema}].BusinessUnit (
    BusinessUnitId int IDENTITY(1,1) NOT NULL CONSTRAINT PK_BusinessUnit PRIMARY KEY,
    Name           nvarchar(200)  NOT NULL CONSTRAINT UQ_BusinessUnit_Name UNIQUE,
    Description    nvarchar(1000) NULL,
    Owner          nvarchar(200)  NULL,
    CreatedAt      datetime2(0)   NOT NULL CONSTRAINT DF_BusinessUnit_CreatedAt DEFAULT SYSUTCDATETIME()
);
GO

IF OBJECT_ID(N'[${schema}].Product', N'U') IS NULL
CREATE TABLE [${schema}].Product (
    ProductId      int IDENTITY(1,1) NOT NULL CONSTRAINT PK_Product PRIMARY KEY,
    Name           nvarchar(200)  NOT NULL CONSTRAINT UQ_Product_Name UNIQUE,
    Description    nvarchar(1000) NULL,
    Owner          nvarchar(200)  NULL,
    BusinessUnitId int            NULL CONSTRAINT FK_Product_BusinessUnit REFERENCES [${schema}].BusinessUnit (BusinessUnitId),
    CreatedAt      datetime2(0)   NOT NULL CONSTRAINT DF_Product_CreatedAt DEFAULT SYSUTCDATETIME()
);
GO
-- Link to the product's page in another tool (CMDB, product catalogue, wiki); https only.
IF COL_LENGTH(N'[${schema}].Product', N'InfoUrl') IS NULL
ALTER TABLE [${schema}].Product ADD InfoUrl nvarchar(400) NULL
    CONSTRAINT CK_Product_InfoUrl CHECK (InfoUrl LIKE N'https://_%' AND InfoUrl NOT LIKE N'%[<>"'' ]%');
GO

-- One row per assessed application (a repository, or an app folder in one). SourceKey is the stable
-- identity the scan matches on: "<git remote URL>#<folder in the repository>", or the app name.
IF OBJECT_ID(N'[${schema}].Application', N'U') IS NULL
CREATE TABLE [${schema}].Application (
    ApplicationId int IDENTITY(1,1) NOT NULL CONSTRAINT PK_Application PRIMARY KEY,
    SourceKey     nvarchar(400)  NOT NULL CONSTRAINT UQ_Application_SourceKey UNIQUE,
    Name          nvarchar(200)  NOT NULL,          -- from the scan (folder name)
    DisplayName   nvarchar(200)  NULL,              -- set by people; shown instead of Name
    Description   nvarchar(1000) NULL,              -- set by people
    Owner         nvarchar(200)  NULL,              -- set by people
    ProductId     int            NULL CONSTRAINT FK_Application_Product REFERENCES [${schema}].Product (ProductId),
    RepositoryUrl nvarchar(400)  NULL,
    SourcePath    nvarchar(400)  NULL,              -- folder in the repository
    FirstSeenAt   datetime2(0)   NOT NULL CONSTRAINT DF_Application_FirstSeenAt DEFAULT SYSUTCDATETIME(),
    LastSeenAt    datetime2(0)   NOT NULL CONSTRAINT DF_Application_LastSeenAt DEFAULT SYSUTCDATETIME(),
    Retired       bit            NOT NULL CONSTRAINT DF_Application_Retired DEFAULT 0, -- set by people: hide from the UI
    SandboxEnabled bit           NOT NULL CONSTRAINT DF_Application_SandboxEnabled DEFAULT 1, -- set by people: deployed to the sandbox
    OutputRepo     nvarchar(400) NULL,              -- set by people: the application's own output repository (36)
    OutputBranch   nvarchar(200) NULL,
    OutputPath     nvarchar(200) NULL,              -- folder in it ('deploy' when NULL)
    OutputMovedAt  datetime2(0)  NULL,              -- set by the LLM queue runner: when its files were moved there
    OutputMovedCommit nvarchar(64) NULL,            -- the commit in OutputRepo that holds them
    OutputNamespace nvarchar(63) NULL,              -- its sandbox namespace (the read token for its repository goes there)
    OutputMoveError nvarchar(800) NULL,             -- why the move did not happen (yet)
    Tags           nvarchar(800) NULL,              -- set by people: comma-separated tags, the front page filters by them (37)
    DeployMode     nvarchar(20)  NULL               -- set by administrators: chart or manifests, NULL the system default (48)
                   CONSTRAINT CK_Application_DeployMode CHECK (DeployMode IN (N'chart', N'manifests'))
);
GO
-- 35: the sandbox can be turned off per application (Admin -> Applications): the scans assess it, but do not deploy it
IF COL_LENGTH(N'[${schema}].Application', N'SandboxEnabled') IS NULL
    ALTER TABLE [${schema}].Application ADD SandboxEnabled bit NOT NULL
        CONSTRAINT DF_Application_SandboxEnabled DEFAULT 1;
GO
-- 36: an application's own output repository (Admin -> Applications, administrators): the LLM queue runner moves its
-- files there once (appoutput.py); afterwards the scans assess it only, and the sandbox deploys it from there
IF COL_LENGTH(N'[${schema}].Application', N'OutputRepo') IS NULL
    ALTER TABLE [${schema}].Application ADD OutputRepo nvarchar(400) NULL, OutputBranch nvarchar(200) NULL,
        OutputPath nvarchar(200) NULL, OutputMovedAt datetime2(0) NULL, OutputMovedCommit nvarchar(64) NULL,
        OutputNamespace nvarchar(63) NULL, OutputMoveError nvarchar(800) NULL;
GO
-- 37: tags of an application (administrators and operators, on its results page; webui.py TAG_RE): comma-separated,
-- the front page filters by them
IF COL_LENGTH(N'[${schema}].Application', N'Tags') IS NULL
    ALTER TABLE [${schema}].Application ADD Tags nvarchar(800) NULL;
GO
-- 48: how its components are written to the output repository (Admin -> Applications, administrators; helmchart.py):
-- HelmReleases of the shared chart or plain manifests; NULL: the system default (deploy.mode in rules/60-security.yaml)
IF COL_LENGTH(N'[${schema}].Application', N'DeployMode') IS NULL
    ALTER TABLE [${schema}].Application ADD DeployMode nvarchar(20) NULL
        CONSTRAINT CK_Application_DeployMode CHECK (DeployMode IN (N'chart', N'manifests'));
GO
-- 49: debug mode in the sandbox (Admin -> Applications, administrators; sandboxdebug.py): its pods run `sleep` with a
-- shell in them instead of starting the application
IF COL_LENGTH(N'[${schema}].Application', N'SandboxDebug') IS NULL
    ALTER TABLE [${schema}].Application ADD SandboxDebug bit NOT NULL
        CONSTRAINT DF_Application_SandboxDebug DEFAULT 0;
GO
-- 63: Make it A+ (telemetry.py, docs/telemetry.md): an administrator turns OpenTelemetry on for an application rated
-- A; the queue runner injects the auto-instrumentation into its sandbox copy and records in TelemetryState (JSON)
-- what it instrumented and whether the application's telemetry arrives
IF COL_LENGTH(N'[${schema}].Application', N'Telemetry') IS NULL
    ALTER TABLE [${schema}].Application ADD Telemetry bit NOT NULL
        CONSTRAINT DF_Application_Telemetry DEFAULT 0, TelemetryState nvarchar(max) NULL;
GO

-- A deployable part of an application (web site, service, worker, desktop client, ...), matched by
-- its project file path inside the application. Created and mapped to its application by the scan.
IF OBJECT_ID(N'[${schema}].Component', N'U') IS NULL
CREATE TABLE [${schema}].Component (
    ComponentId   int IDENTITY(1,1) NOT NULL CONSTRAINT PK_Component PRIMARY KEY,
    ApplicationId int           NOT NULL CONSTRAINT FK_Component_Application REFERENCES [${schema}].Application (ApplicationId),
    ProjectPath   nvarchar(400) NOT NULL,
    Name          nvarchar(200) NOT NULL,
    FirstSeenAt   datetime2(0)  NOT NULL CONSTRAINT DF_Component_FirstSeenAt DEFAULT SYSUTCDATETIME(),
    LastSeenAt    datetime2(0)  NOT NULL CONSTRAINT DF_Component_LastSeenAt DEFAULT SYSUTCDATETIME(),
    CONSTRAINT UQ_Component_Path UNIQUE (ApplicationId, ProjectPath)
);
GO

-- One row per scan of an application. History is kept; the views pick the latest.
IF OBJECT_ID(N'[${schema}].ApplicationAssessment', N'U') IS NULL
CREATE TABLE [${schema}].ApplicationAssessment (
    AssessmentId   int IDENTITY(1,1) NOT NULL CONSTRAINT PK_ApplicationAssessment PRIMARY KEY,
    ApplicationId  int            NOT NULL CONSTRAINT FK_ApplicationAssessment_Application REFERENCES [${schema}].Application (ApplicationId),
    AssessedAt     datetime2(0)   NOT NULL CONSTRAINT DF_ApplicationAssessment_AssessedAt DEFAULT SYSUTCDATETIME(),
    Rating         char(1)        NOT NULL CONSTRAINT FK_ApplicationAssessment_Rating REFERENCES [${schema}].Rating (Rating),
    Score          int            NOT NULL,         -- readiness 0-100
    Confidence     decimal(4,2)   NOT NULL,         -- 0-1, how sure the rules are
    Summary        nvarchar(2000) NOT NULL,
    Verified       bit            NOT NULL CONSTRAINT DF_ApplicationAssessment_Verified DEFAULT 0, -- built and run (analyze)
    SourceCommit   nvarchar(64)   NULL,
    SourceBranch   nvarchar(200)  NULL,
    ToolVersion    nvarchar(64)   NULL,
    ReportJson     nvarchar(max)  NULL              -- the full assessment.json entry
);
GO
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'IX_ApplicationAssessment_App' AND object_id = OBJECT_ID(N'[${schema}].ApplicationAssessment'))
CREATE INDEX IX_ApplicationAssessment_App ON [${schema}].ApplicationAssessment (ApplicationId, AssessedAt DESC, AssessmentId DESC);
GO

IF OBJECT_ID(N'[${schema}].ComponentAssessment', N'U') IS NULL
CREATE TABLE [${schema}].ComponentAssessment (
    AssessmentId       int           NOT NULL CONSTRAINT FK_ComponentAssessment_Assessment REFERENCES [${schema}].ApplicationAssessment (AssessmentId) ON DELETE CASCADE,
    ComponentId        int           NOT NULL CONSTRAINT FK_ComponentAssessment_Component REFERENCES [${schema}].Component (ComponentId),
    Role               nvarchar(40)  NOT NULL,      -- web, worker, console, desktop, ...
    Tier               nvarchar(40)  NOT NULL,      -- server, platform, database, client, other
    TargetFramework    nvarchar(200) NULL,
    Verdict            nvarchar(20)  NOT NULL,      -- info, config, refactor, rewrite, blocker
    VerdictText        nvarchar(200) NOT NULL,
    Score              int           NOT NULL,
    Confidence         decimal(4,2)  NOT NULL,
    WindowsContainerOk bit           NOT NULL,      -- a Windows container is a workable stop-gap
    VerifyStatus       nvarchar(40)  NULL,          -- ok, ok-external, finding, build-failed, run-failed (analyze only)
    VerifyDetail       nvarchar(2000) NULL,
    CONSTRAINT PK_ComponentAssessment PRIMARY KEY (AssessmentId, ComponentId)
);
GO

-- ComponentId NULL: a finding about the repository as a whole.
IF OBJECT_ID(N'[${schema}].Finding', N'U') IS NULL
CREATE TABLE [${schema}].Finding (
    FindingId    bigint IDENTITY(1,1) NOT NULL CONSTRAINT PK_Finding PRIMARY KEY,
    AssessmentId int            NOT NULL CONSTRAINT FK_Finding_Assessment REFERENCES [${schema}].ApplicationAssessment (AssessmentId) ON DELETE CASCADE,
    ComponentId  int            NULL CONSTRAINT FK_Finding_Component REFERENCES [${schema}].Component (ComponentId),
    RuleId       nvarchar(200)  NOT NULL,
    Severity     nvarchar(20)   NOT NULL,           -- as it counts for this component
    RuleSeverity nvarchar(20)   NOT NULL,           -- as written in the rule
    Category     nvarchar(100)  NULL,
    Title        nvarchar(400)  NOT NULL,
    Why          nvarchar(max)  NULL,
    Fix          nvarchar(max)  NULL,
    Via          nvarchar(200)  NULL,               -- library the finding comes from
    OnlyCommands nvarchar(400)  NULL,               -- only these optional commands are affected
    Evidence     nvarchar(2000) NULL,
    Refs         nvarchar(max)  NULL,               -- JSON array of reference URLs
    Source       nvarchar(40)   NULL                -- curated, learned, runtime
);
GO
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'IX_Finding_Assessment' AND object_id = OBJECT_ID(N'[${schema}].Finding'))
CREATE INDEX IX_Finding_Assessment ON [${schema}].Finding (AssessmentId, ComponentId);
GO

-- Migration assistant (rules/migrations.yaml): for each component that is not ready, the concrete
-- replacements (PlanJson) and a self-contained prompt for an AI coding agent.
IF OBJECT_ID(N'[${schema}].ComponentMigration', N'U') IS NULL
CREATE TABLE [${schema}].ComponentMigration (
    AssessmentId  int            NOT NULL,
    ComponentId   int            NOT NULL,
    Outcome       nvarchar(40)   NOT NULL,         -- linux-container, partial, stays-on-windows
    ItemCount     int            NOT NULL,
    PlanJson      nvarchar(max)  NOT NULL,         -- items: replace, with, kind, packages, steps, verify, refs, findings
    AgentPrompt   nvarchar(max)  NULL,             -- NULL when nothing in the component can be changed
    CONSTRAINT PK_ComponentMigration PRIMARY KEY (AssessmentId, ComponentId),
    CONSTRAINT FK_ComponentMigration_ComponentAssessment FOREIGN KEY (AssessmentId, ComponentId)
        REFERENCES [${schema}].ComponentAssessment (AssessmentId, ComponentId) ON DELETE CASCADE
);
GO

-- What the sandbox cluster showed after Argo CD / Flux deployed a component (`containerizer org
-- --verify-sandbox`, `containerizer sandbox verify`). One row per component and check; history is kept.
-- Status: healthy, failing, pending, scheduled, not-found, error. LogTail is a redacted tail of the
-- failing container's log: the scanner writes it, the reader role cannot read it (only the view).
IF OBJECT_ID(N'[${schema}].SandboxCheck', N'U') IS NULL
CREATE TABLE [${schema}].SandboxCheck (
    CheckId       bigint IDENTITY(1,1) NOT NULL CONSTRAINT PK_SandboxCheck PRIMARY KEY,
    ApplicationId int            NOT NULL CONSTRAINT FK_SandboxCheck_Application REFERENCES [${schema}].Application (ApplicationId),
    ComponentId   int            NULL CONSTRAINT FK_SandboxCheck_Component REFERENCES [${schema}].Component (ComponentId),
    CheckedAt     datetime2(0)   NOT NULL CONSTRAINT DF_SandboxCheck_CheckedAt DEFAULT SYSUTCDATETIME(),
    Status        nvarchar(20)   NOT NULL,
    Reason        nvarchar(2000) NULL,             -- why not healthy, or "2/2 ready"
    GitOps        nvarchar(20)   NULL,             -- argocd, flux
    Namespace     nvarchar(63)   NOT NULL,
    Workloads     nvarchar(400)  NULL,             -- Deployment/web, CronJob/report, ...
    ImageRef      nvarchar(400)  NULL,
    Revision      nvarchar(64)   NULL,             -- output repository commit that was checked
    Ready         nvarchar(20)   NULL,             -- ready/desired replicas
    Restarts      int            NULL,
    RuleId        nvarchar(200)  NULL,             -- failure rule that explained it (rules/50-failures.yaml)
    Outcome       nvarchar(20)   NULL,             -- environment, external, code, platform, retry
    Diagnosis     nvarchar(2000) NULL,
    Events        nvarchar(max)  NULL,             -- JSON: recent Warning events (reason, message, count)
    LogTail       nvarchar(max)  NULL              -- redacted; not granted to the reader role
);
GO
-- 11: the component's public HTTPS URL (Sandbox HTTPS, docs/sandbox-https.md) and what opening it gave
IF COL_LENGTH(N'[${schema}].SandboxCheck', N'Url') IS NULL
    ALTER TABLE [${schema}].SandboxCheck ADD Url nvarchar(300) NULL, UrlCheck nvarchar(300) NULL;
GO
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'IX_SandboxCheck_Component' AND object_id = OBJECT_ID(N'[${schema}].SandboxCheck'))
CREATE INDEX IX_SandboxCheck_Component ON [${schema}].SandboxCheck (ApplicationId, ComponentId, CheckedAt DESC, CheckId DESC);
GO

-- How the generator pointed a component at the sandbox identity provider (`containerizer org` with a
-- sandbox domain, docs/sandbox-idp.md): one row per component, protocol and run. Nothing secret: client
-- ids, URLs and the names of the settings that were overridden.
IF OBJECT_ID(N'[${schema}].SandboxIdpClient', N'U') IS NULL
CREATE TABLE [${schema}].SandboxIdpClient (
    ClientRowId   bigint IDENTITY(1,1) NOT NULL CONSTRAINT PK_SandboxIdpClient PRIMARY KEY,
    AssessmentId  int            NOT NULL CONSTRAINT FK_SandboxIdpClient_Assessment REFERENCES [${schema}].ApplicationAssessment (AssessmentId) ON DELETE CASCADE,
    ComponentId   int            NOT NULL CONSTRAINT FK_SandboxIdpClient_Component REFERENCES [${schema}].Component (ComponentId),
    WrittenAt     datetime2(0)   NOT NULL CONSTRAINT DF_SandboxIdpClient_WrittenAt DEFAULT SYSUTCDATETIME(),
    Protocol      nvarchar(10)   NOT NULL,          -- oidc, wsfed, saml, none (could not be registered: Notes)
    IdpUrl        nvarchar(300)  NOT NULL,          -- https://containerizer-idp.<domain>
    AppUrl        nvarchar(300)  NULL,
    Identifier    nvarchar(400)  NULL,              -- OIDC client id, WS-Fed realm, SAML entity id
    MetadataUrl   nvarchar(400)  NULL,
    Settings      nvarchar(max)  NULL,              -- JSON: overridden settings (name -> value) and the secret's name
    Notes         nvarchar(2000) NULL
);
GO
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'IX_SandboxIdpClient_Assessment' AND object_id = OBJECT_ID(N'[${schema}].SandboxIdpClient'))
CREATE INDEX IX_SandboxIdpClient_Assessment ON [${schema}].SandboxIdpClient (AssessmentId, ComponentId);
GO

MERGE [${schema}].Rating AS t
USING (VALUES
    ('A', N'Container-ready', N'Modern stack, containers with configuration only, no code changes', 1),
    ('B', N'Minor refactoring', N'Small code changes', 2),
    ('C', N'Partial', N'Some components must stay on Windows, the rest need at most minor changes', 3),
    ('D', N'Major refactoring', N'Framework port needed', 4),
    ('E', N'Not feasible', N'Core depends on Windows-only technology', 5)
) AS s (Rating, Title, Description, SortOrder)
ON t.Rating = s.Rating
WHEN MATCHED THEN UPDATE SET Title = s.Title, Description = s.Description, SortOrder = s.SortOrder
WHEN NOT MATCHED THEN INSERT (Rating, Title, Description, SortOrder) VALUES (s.Rating, s.Title, s.Description, s.SortOrder);
GO

-- 16: work estimates are gone (they said little once AI coding agents do the migration work); drop
-- the EffortDays columns of databases created before. The views below are recreated without them.
IF COL_LENGTH(N'[${schema}].ApplicationAssessment', N'EffortDays') IS NOT NULL
    ALTER TABLE [${schema}].ApplicationAssessment DROP COLUMN EffortDays;
IF COL_LENGTH(N'[${schema}].ComponentAssessment', N'EffortDays') IS NOT NULL
    ALTER TABLE [${schema}].ComponentAssessment DROP COLUMN EffortDays;
IF COL_LENGTH(N'[${schema}].Finding', N'EffortDays') IS NOT NULL
    ALTER TABLE [${schema}].Finding DROP COLUMN EffortDays;
IF COL_LENGTH(N'[${schema}].ComponentMigration', N'EffortDays') IS NOT NULL
    ALTER TABLE [${schema}].ComponentMigration DROP COLUMN EffortDays;
GO

-- Rule review (docs/rule-review.md): what the learning loop learns waits here until a person approves or
-- rejects it. Fingerprint identifies what a rule does (not when or where it was learned), so the same
-- rule learned again adds evidence instead of a second candidate, and a rejected rule is not proposed
-- again. The scan proposes through ProposeRuleCandidate only (it cannot set a status); reviewers decide
-- through the admin login. Status changes are in the AuditLog.
IF OBJECT_ID(N'[${schema}].RuleCandidate', N'U') IS NULL
CREATE TABLE [${schema}].RuleCandidate (
    CandidateId    int IDENTITY(1,1) NOT NULL CONSTRAINT PK_RuleCandidate PRIMARY KEY,
    Kind           nvarchar(20)   NOT NULL CONSTRAINT CK_RuleCandidate_Kind CHECK (Kind IN (N'rule', N'failure', N'package')),
    Fingerprint    char(64)       NOT NULL CONSTRAINT UQ_RuleCandidate_Fingerprint UNIQUE,
    RuleId         nvarchar(200)  NOT NULL,
    Title          nvarchar(400)  NOT NULL,
    Source         nvarchar(40)   NOT NULL,         -- learned (build and run) or ai (proposed by the LLM)
    TargetFile     nvarchar(200)  NOT NULL,         -- ruleset file it is added to when approved
    RuleYaml       nvarchar(max)  NOT NULL,         -- the rule as learned
    Diff           nvarchar(max)  NULL,             -- unified diff of TargetFile when it was proposed
    Confidence     decimal(4,2)   NOT NULL,
    Model          nvarchar(200)  NULL,             -- the LLM that proposed it, if any
    LearnedFrom    nvarchar(400)  NULL,             -- application/component
    Status         nvarchar(20)   NOT NULL CONSTRAINT DF_RuleCandidate_Status DEFAULT N'pending'
                   CONSTRAINT CK_RuleCandidate_Status CHECK (Status IN (N'pending', N'approved', N'rejected')),
    SeenCount      int            NOT NULL CONSTRAINT DF_RuleCandidate_SeenCount DEFAULT 1,
    FirstSeenAt    datetime2(0)   NOT NULL CONSTRAINT DF_RuleCandidate_FirstSeenAt DEFAULT SYSUTCDATETIME(),
    LastSeenAt     datetime2(0)   NOT NULL CONSTRAINT DF_RuleCandidate_LastSeenAt DEFAULT SYSUTCDATETIME(),
    ReviewedBy     nvarchar(256)  NULL,
    ReviewedByName nvarchar(256)  NULL,
    ReviewedAt     datetime2(0)   NULL,
    ReviewNote     nvarchar(1000) NULL,
    FinalYaml      nvarchar(max)  NULL,             -- the rule as approved (after the reviewer's edits)
    AppliedAs      nvarchar(20)   NULL,             -- pr or direct
    PullRequestUrl nvarchar(400)  NULL,
    ClaimedBy      nvarchar(256)  NULL,             -- a reviewer applying it right now (expires after 10 minutes)
    ClaimedAt      datetime2(0)   NULL
);
GO
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'IX_RuleCandidate_Status' AND object_id = OBJECT_ID(N'[${schema}].RuleCandidate'))
CREATE INDEX IX_RuleCandidate_Status ON [${schema}].RuleCandidate (Status, LastSeenAt DESC);
GO

-- Why a rule was learned: one row each time a run learned it (the latest 20 are kept). Logs have
-- credentials masked before they are stored.
IF OBJECT_ID(N'[${schema}].RuleEvidence', N'U') IS NULL
CREATE TABLE [${schema}].RuleEvidence (
    EvidenceId     bigint IDENTITY(1,1) NOT NULL CONSTRAINT PK_RuleEvidence PRIMARY KEY,
    CandidateId    int            NOT NULL CONSTRAINT FK_RuleEvidence_Candidate REFERENCES [${schema}].RuleCandidate (CandidateId) ON DELETE CASCADE,
    SeenAt         datetime2(0)   NOT NULL CONSTRAINT DF_RuleEvidence_SeenAt DEFAULT SYSUTCDATETIME(),
    Application    nvarchar(200)  NULL,
    Component      nvarchar(200)  NULL,
    RepositoryUrl  nvarchar(400)  NULL,
    SourceCommit   nvarchar(64)   NULL,
    Stage          nvarchar(20)   NULL,             -- build or run: where the failure behind it happened
    Outcome        nvarchar(40)   NULL,             -- verification status of the component (ok, finding, ...)
    ExitReason     nvarchar(2000) NULL,             -- the attempts: failure rule, exit code, diagnosis
    LogExcerpt     nvarchar(max)  NULL,             -- tail of the failing build or run log
    Model          nvarchar(200)  NULL,
    AttemptsJson   nvarchar(max)  NULL
);
GO
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'IX_RuleEvidence_Candidate' AND object_id = OBJECT_ID(N'[${schema}].RuleEvidence'))
CREATE INDEX IX_RuleEvidence_Candidate ON [${schema}].RuleEvidence (CandidateId, SeenAt DESC);
GO

CREATE OR ALTER PROCEDURE [${schema}].ProposeRuleCandidate
    @Kind nvarchar(20), @Fingerprint char(64), @RuleId nvarchar(200), @Title nvarchar(400), @Source nvarchar(40),
    @TargetFile nvarchar(200), @RuleYaml nvarchar(max), @Diff nvarchar(max), @Confidence decimal(4,2),
    @Model nvarchar(200), @LearnedFrom nvarchar(400),
    @Application nvarchar(200), @Component nvarchar(200), @RepositoryUrl nvarchar(400), @SourceCommit nvarchar(64),
    @Stage nvarchar(20), @Outcome nvarchar(40), @ExitReason nvarchar(2000), @LogExcerpt nvarchar(max),
    @EvidenceModel nvarchar(200), @AttemptsJson nvarchar(max)
AS
BEGIN
    SET NOCOUNT ON;
    SET XACT_ABORT ON;
    DECLARE @id int, @status nvarchar(20), @result nvarchar(20);
    BEGIN TRANSACTION;
    SELECT @id = CandidateId, @status = Status FROM [${schema}].RuleCandidate WITH (UPDLOCK, HOLDLOCK)
    WHERE Fingerprint = @Fingerprint;
    IF @id IS NULL
    BEGIN
        INSERT [${schema}].RuleCandidate (Kind, Fingerprint, RuleId, Title, Source, TargetFile, RuleYaml, Diff, Confidence,
                                          Model, LearnedFrom)
        VALUES (@Kind, @Fingerprint, @RuleId, @Title, @Source, @TargetFile, @RuleYaml, @Diff, @Confidence, @Model, @LearnedFrom);
        SET @id = CAST(SCOPE_IDENTITY() AS int);
        SET @result = N'new';
    END
    ELSE IF @status = N'pending'
    BEGIN
        UPDATE [${schema}].RuleCandidate SET SeenCount = SeenCount + 1, LastSeenAt = SYSUTCDATETIME(),
               Confidence = CASE WHEN @Confidence > Confidence THEN @Confidence ELSE Confidence END
        WHERE CandidateId = @id;
        SET @result = N'seen';
    END
    ELSE
        SET @result = @status;           -- rejected: remembered and not proposed again; approved: in the ruleset
    IF @result IN (N'new', N'seen')
    BEGIN
        INSERT [${schema}].RuleEvidence (CandidateId, Application, Component, RepositoryUrl, SourceCommit, Stage, Outcome,
                                         ExitReason, LogExcerpt, Model, AttemptsJson)
        VALUES (@id, @Application, @Component, @RepositoryUrl, @SourceCommit, @Stage, @Outcome, @ExitReason, @LogExcerpt,
                @EvidenceModel, @AttemptsJson);
        DELETE [${schema}].RuleEvidence WHERE CandidateId = @id AND EvidenceId NOT IN
            (SELECT TOP (20) EvidenceId FROM [${schema}].RuleEvidence WHERE CandidateId = @id ORDER BY EvidenceId DESC);
    END
    COMMIT TRANSACTION;
    SELECT @id AS CandidateId, @result AS Result;
END;
GO

-- Audit trail: one row per changed row of BusinessUnit, Product and Application (mapping and the
-- people-maintained columns; routine LastSeenAt updates by the scan are not logged). Written by
-- triggers, so changes made directly with SQL are recorded too. Who: the admin UI and the API set the
-- signed-in user or API client in SESSION_CONTEXT (read-only for the connection); otherwise it is the
-- database login.
-- DbLogin is always the real database login. Nobody is granted UPDATE or DELETE on this table.
IF OBJECT_ID(N'[${schema}].AuditLog', N'U') IS NULL
CREATE TABLE [${schema}].AuditLog (
    AuditId       bigint IDENTITY(1,1) NOT NULL CONSTRAINT PK_AuditLog PRIMARY KEY,
    ChangedAt     datetime2(3)  NOT NULL CONSTRAINT DF_AuditLog_ChangedAt DEFAULT SYSUTCDATETIME(),
    ChangedBy     nvarchar(256) NOT NULL,          -- user (e-mail / UPN) or database login
    ChangedByName nvarchar(256) NULL,              -- display name from the sign-in
    DbLogin       nvarchar(256) NOT NULL CONSTRAINT DF_AuditLog_DbLogin DEFAULT ORIGINAL_LOGIN(),
    Via           nvarchar(20)  NOT NULL,          -- admin UI, API, scan, SQL
    TableName     nvarchar(50)  NOT NULL,
    RowId         int           NOT NULL,
    RowName       nvarchar(200) NULL,
    Action        nvarchar(10)  NOT NULL,          -- insert, update, delete
    OldValues     nvarchar(max) NULL,              -- JSON
    NewValues     nvarchar(max) NULL               -- JSON
);
GO
-- The role the change was made in (admin, operator, product owner, API client), from the same
-- read-only SESSION_CONTEXT as the user; NULL for scans and direct SQL.
IF COL_LENGTH(N'[${schema}].AuditLog', N'ChangedByRole') IS NULL
ALTER TABLE [${schema}].AuditLog ADD ChangedByRole nvarchar(40) NULL
    CONSTRAINT DF_AuditLog_ChangedByRole DEFAULT CAST(SESSION_CONTEXT(N'containerizer.role') AS nvarchar(40));
GO
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'IX_AuditLog_ChangedAt' AND object_id = OBJECT_ID(N'[${schema}].AuditLog'))
CREATE INDEX IX_AuditLog_ChangedAt ON [${schema}].AuditLog (ChangedAt DESC) INCLUDE (TableName, RowId);
GO
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'IX_AuditLog_Row' AND object_id = OBJECT_ID(N'[${schema}].AuditLog'))
CREATE INDEX IX_AuditLog_Row ON [${schema}].AuditLog (TableName, RowId, ChangedAt DESC);
GO

-- Access log (optional, CONTAINERIZER_VIEW_AUDIT=true): who signed in to the web UI and which results
-- pages they opened. Written by the web UI through its admin login; nobody is granted UPDATE or DELETE.
IF OBJECT_ID(N'[${schema}].AccessLog', N'U') IS NULL
CREATE TABLE [${schema}].AccessLog (
    AccessId      bigint IDENTITY(1,1) NOT NULL CONSTRAINT PK_AccessLog PRIMARY KEY,
    At            datetime2(3)  NOT NULL CONSTRAINT DF_AccessLog_At DEFAULT SYSUTCDATETIME(),
    UserName      nvarchar(256) NOT NULL,          -- e-mail / UPN, or sub:<subject id>
    DisplayName   nvarchar(256) NULL,
    Event         nvarchar(20)  NOT NULL,          -- sign-in, sign-in refused, sign-out, view
    Path          nvarchar(400) NULL,              -- page opened (no query string except the business unit filter)
    ApplicationId int           NULL,              -- the application whose page was opened
    ClientAddress nvarchar(64)  NULL,              -- address the request came from (a proxy, if there is one)
    DbLogin       nvarchar(256) NOT NULL CONSTRAINT DF_AccessLog_DbLogin DEFAULT ORIGINAL_LOGIN()
);
GO
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'IX_AccessLog_At' AND object_id = OBJECT_ID(N'[${schema}].AccessLog'))
CREATE INDEX IX_AccessLog_At ON [${schema}].AccessLog (At DESC) INCLUDE (UserName, Event, ApplicationId);
GO
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'IX_AccessLog_User' AND object_id = OBJECT_ID(N'[${schema}].AccessLog'))
CREATE INDEX IX_AccessLog_User ON [${schema}].AccessLog (UserName, At DESC);
GO

-- Dev database backups operators upload for the sandbox (one per application). The file itself is
-- stored by the web UI in CONTAINERIZER_DEV_DB_DIR under StoredAs (named by its SHA-256); the scan
-- restores it into a database next to the application in the sandbox, and sets the application's
-- connection settings following Prompt. Changes are in AuditLog (the prompt is not copied there).
IF OBJECT_ID(N'[${schema}].DevDatabase', N'U') IS NULL
CREATE TABLE [${schema}].DevDatabase (
    DevDatabaseId int IDENTITY(1,1) NOT NULL CONSTRAINT PK_DevDatabase PRIMARY KEY,
    ApplicationId int            NOT NULL CONSTRAINT FK_DevDatabase_Application REFERENCES [${schema}].Application (ApplicationId)
                                 CONSTRAINT UQ_DevDatabase_Application UNIQUE,
    Engine        nvarchar(20)   NOT NULL CONSTRAINT CK_DevDatabase_Engine CHECK (Engine IN (N'sqlserver', N'postgres', N'mysql')),
    DatabaseName  nvarchar(128)  NOT NULL,
    FileName      nvarchar(200)  NOT NULL,       -- as uploaded
    SizeBytes     bigint         NOT NULL,
    Sha256        char(64)       NOT NULL,
    StoredAs      nvarchar(100)  NOT NULL,       -- <sha256>.<bak|dump|sql|sql.gz>
    Prompt        nvarchar(max)  NULL,           -- how to point the application at the database
    UploadedAt    datetime2(0)   NOT NULL CONSTRAINT DF_DevDatabase_UploadedAt DEFAULT SYSUTCDATETIME(),
    UploadedBy    nvarchar(256)  NOT NULL
);
GO
-- 14: PostgreSQL and MySQL backups too (databases made before allow SQL Server only)
IF EXISTS (SELECT 1 FROM sys.check_constraints WHERE name = N'CK_DevDatabase_Engine'
           AND parent_object_id = OBJECT_ID(N'[${schema}].DevDatabase') AND definition NOT LIKE N'%mysql%')
    ALTER TABLE [${schema}].DevDatabase DROP CONSTRAINT CK_DevDatabase_Engine;
GO
IF NOT EXISTS (SELECT 1 FROM sys.check_constraints WHERE name = N'CK_DevDatabase_Engine'
               AND parent_object_id = OBJECT_ID(N'[${schema}].DevDatabase'))
    ALTER TABLE [${schema}].DevDatabase ADD CONSTRAINT CK_DevDatabase_Engine CHECK (Engine IN (N'sqlserver', N'postgres', N'mysql'));
GO

-- Lab services the appliance runs in its sandbox cluster for the scanned apps (labservices.py,
-- docs/lab-services.md): on or off, set by administrators on Admin -> Lab services. The system agent
-- applies the switches; this table is what the page shows and, through its trigger, the change history.
IF OBJECT_ID(N'[${schema}].LabService', N'U') IS NULL
CREATE TABLE [${schema}].LabService (
    LabServiceId  int IDENTITY(1,1) NOT NULL CONSTRAINT PK_LabService PRIMARY KEY,
    Name          nvarchar(20)   NOT NULL CONSTRAINT UQ_LabService_Name UNIQUE,
    Title         nvarchar(100)  NOT NULL,
    Enabled       bit            NOT NULL,
    Note          nvarchar(400)  NULL,           -- why, from the administrator
    ChangedAt     datetime2(0)   NOT NULL CONSTRAINT DF_LabService_ChangedAt DEFAULT SYSUTCDATETIME()
);
GO
-- the services and their defaults (SQL Server was already there for dev database restores)
INSERT [${schema}].LabService (Name, Title, Enabled)
SELECT v.Name, v.Title, v.Enabled
FROM (VALUES (N'sqlserver', N'SQL Server', 1), (N'postgres', N'PostgreSQL', 0), (N'redis', N'Redis', 0),
             (N's3', N'S3 object storage', 0), (N'azure-blob', N'Azure Blob storage', 0), (N'mysql', N'MySQL', 0),
             (N'mongodb', N'MongoDB', 0), (N'rabbitmq', N'RabbitMQ', 0), (N'kafka', N'Kafka', 0), (N'sftp', N'SFTP', 0),
             (N'smtp', N'Mail (SMTP)', 1)
     ) v (Name, Title, Enabled)
WHERE NOT EXISTS (SELECT 1 FROM [${schema}].LabService x WHERE x.Name = v.Name);
GO

CREATE OR ALTER FUNCTION [${schema}].fnAuditWho()
RETURNS TABLE AS RETURN
SELECT COALESCE(CAST(SESSION_CONTEXT(N'containerizer.user') AS nvarchar(256)), ORIGINAL_LOGIN()) AS ChangedBy,
       CAST(SESSION_CONTEXT(N'containerizer.user_name') AS nvarchar(256)) AS ChangedByName,
       CASE WHEN SESSION_CONTEXT(N'containerizer.user') IS NOT NULL
                 THEN COALESCE(CAST(SESSION_CONTEXT(N'containerizer.via') AS nvarchar(20)), N'admin UI')
            WHEN IS_ROLEMEMBER(N'${schema}_writer') = 1 AND IS_ROLEMEMBER(N'db_owner') = 0 THEN N'scan'
            ELSE N'SQL' END AS Via;
GO

CREATE OR ALTER TRIGGER [${schema}].trBusinessUnitAudit ON [${schema}].BusinessUnit
AFTER INSERT, UPDATE, DELETE AS
BEGIN
    SET NOCOUNT ON;
    INSERT [${schema}].AuditLog (ChangedBy, ChangedByName, Via, TableName, RowId, RowName, Action, OldValues, NewValues)
    SELECT w.ChangedBy, w.ChangedByName, w.Via, N'BusinessUnit', COALESCE(i.BusinessUnitId, d.BusinessUnitId),
           COALESCE(i.Name, d.Name),
           CASE WHEN d.BusinessUnitId IS NULL THEN N'insert' WHEN i.BusinessUnitId IS NULL THEN N'delete' ELSE N'update' END,
           CASE WHEN d.BusinessUnitId IS NOT NULL THEN (SELECT d.Name, d.Description, d.Owner FOR JSON PATH, WITHOUT_ARRAY_WRAPPER, INCLUDE_NULL_VALUES) END,
           CASE WHEN i.BusinessUnitId IS NOT NULL THEN (SELECT i.Name, i.Description, i.Owner FOR JSON PATH, WITHOUT_ARRAY_WRAPPER, INCLUDE_NULL_VALUES) END
    FROM inserted i FULL OUTER JOIN deleted d ON d.BusinessUnitId = i.BusinessUnitId
    CROSS JOIN [${schema}].fnAuditWho() w
    WHERE d.BusinessUnitId IS NULL OR i.BusinessUnitId IS NULL
       OR EXISTS (SELECT i.Name, i.Description, i.Owner EXCEPT SELECT d.Name, d.Description, d.Owner);
END;
GO

CREATE OR ALTER TRIGGER [${schema}].trProductAudit ON [${schema}].Product
AFTER INSERT, UPDATE, DELETE AS
BEGIN
    SET NOCOUNT ON;
    INSERT [${schema}].AuditLog (ChangedBy, ChangedByName, Via, TableName, RowId, RowName, Action, OldValues, NewValues)
    SELECT w.ChangedBy, w.ChangedByName, w.Via, N'Product', COALESCE(i.ProductId, d.ProductId), COALESCE(i.Name, d.Name),
           CASE WHEN d.ProductId IS NULL THEN N'insert' WHEN i.ProductId IS NULL THEN N'delete' ELSE N'update' END,
           CASE WHEN d.ProductId IS NOT NULL THEN (SELECT d.Name, d.Description, d.Owner, d.InfoUrl,
                (SELECT b.Name FROM [${schema}].BusinessUnit b WHERE b.BusinessUnitId = d.BusinessUnitId) AS BusinessUnit
                FOR JSON PATH, WITHOUT_ARRAY_WRAPPER, INCLUDE_NULL_VALUES) END,
           CASE WHEN i.ProductId IS NOT NULL THEN (SELECT i.Name, i.Description, i.Owner, i.InfoUrl,
                (SELECT b.Name FROM [${schema}].BusinessUnit b WHERE b.BusinessUnitId = i.BusinessUnitId) AS BusinessUnit
                FOR JSON PATH, WITHOUT_ARRAY_WRAPPER, INCLUDE_NULL_VALUES) END
    FROM inserted i FULL OUTER JOIN deleted d ON d.ProductId = i.ProductId
    CROSS JOIN [${schema}].fnAuditWho() w
    WHERE d.ProductId IS NULL OR i.ProductId IS NULL
       OR EXISTS (SELECT i.Name, i.Description, i.Owner, i.InfoUrl, i.BusinessUnitId
                  EXCEPT SELECT d.Name, d.Description, d.Owner, d.InfoUrl, d.BusinessUnitId);
END;
GO

CREATE OR ALTER TRIGGER [${schema}].trApplicationAudit ON [${schema}].Application
AFTER INSERT, UPDATE, DELETE AS
BEGIN
    SET NOCOUNT ON;
    INSERT [${schema}].AuditLog (ChangedBy, ChangedByName, Via, TableName, RowId, RowName, Action, OldValues, NewValues)
    SELECT w.ChangedBy, w.ChangedByName, w.Via, N'Application', COALESCE(i.ApplicationId, d.ApplicationId),
           COALESCE(i.DisplayName, i.Name, d.DisplayName, d.Name),
           CASE WHEN d.ApplicationId IS NULL THEN N'insert' WHEN i.ApplicationId IS NULL THEN N'delete' ELSE N'update' END,
           CASE WHEN d.ApplicationId IS NOT NULL THEN (SELECT d.Name, d.DisplayName, d.Description, d.Owner, d.Retired, d.SandboxEnabled,
                d.OutputRepo, d.OutputBranch, d.OutputPath, d.Tags, d.DeployMode, d.SandboxDebug,
                (SELECT p.Name FROM [${schema}].Product p WHERE p.ProductId = d.ProductId) AS Product
                FOR JSON PATH, WITHOUT_ARRAY_WRAPPER, INCLUDE_NULL_VALUES) END,
           CASE WHEN i.ApplicationId IS NOT NULL THEN (SELECT i.Name, i.DisplayName, i.Description, i.Owner, i.Retired, i.SandboxEnabled,
                i.OutputRepo, i.OutputBranch, i.OutputPath, i.Tags, i.DeployMode, i.SandboxDebug,
                (SELECT p.Name FROM [${schema}].Product p WHERE p.ProductId = i.ProductId) AS Product
                FOR JSON PATH, WITHOUT_ARRAY_WRAPPER, INCLUDE_NULL_VALUES) END
    FROM inserted i FULL OUTER JOIN deleted d ON d.ApplicationId = i.ApplicationId
    CROSS JOIN [${schema}].fnAuditWho() w
    WHERE d.ApplicationId IS NULL OR i.ApplicationId IS NULL
       OR EXISTS (SELECT i.Name, i.DisplayName, i.Description, i.Owner, i.Retired, i.SandboxEnabled, i.ProductId,
                         i.OutputRepo, i.OutputBranch, i.OutputPath, i.Tags, i.DeployMode, i.SandboxDebug
                  EXCEPT SELECT d.Name, d.DisplayName, d.Description, d.Owner, d.Retired, d.SandboxEnabled, d.ProductId,
                         d.OutputRepo, d.OutputBranch, d.OutputPath, d.Tags, d.DeployMode, d.SandboxDebug);
END;
GO

-- Organization scans (`containerizer worker`, docs/scheduled-scans.md). Administrators define them on the
-- admin pages: which organization, where the results go, and when to run. Tokens are never stored here:
-- they are in SourceCredential, matched by organization and output repository URL. TokenEnv and
-- OutputTokenEnv are no longer used (kept for older databases). The worker sets NextRunAt.
IF OBJECT_ID(N'[${schema}].OrgScan', N'U') IS NULL
CREATE TABLE [${schema}].OrgScan (
    ScanId          int IDENTITY(1,1) NOT NULL CONSTRAINT PK_OrgScan PRIMARY KEY,
    Name            nvarchar(200) NOT NULL CONSTRAINT UQ_OrgScan_Name UNIQUE,
    Provider        nvarchar(20)  NOT NULL CONSTRAINT CK_OrgScan_Provider CHECK (Provider IN (N'azure-devops', N'github', N'gitlab')),
    Organization    nvarchar(200) NOT NULL,
    ApiUrl          nvarchar(400) NULL CONSTRAINT CK_OrgScan_ApiUrl CHECK (ApiUrl LIKE N'https://_%' AND ApiUrl NOT LIKE N'%[<>"'' ]%'),
    TokenEnv        nvarchar(64)  NULL,
    Registry        nvarchar(400) NOT NULL,
    OutputRepo      nvarchar(400) NULL CONSTRAINT CK_OrgScan_OutputRepo CHECK (OutputRepo LIKE N'https://_%' AND OutputRepo NOT LIKE N'%[<>"'' ]%'),
    OutputBranch    nvarchar(200) NOT NULL CONSTRAINT DF_OrgScan_OutputBranch DEFAULT N'main',
    OutputTokenEnv  nvarchar(64)  NULL,
    ImagePullSecret nvarchar(253) NULL,
    IncludeRegex    nvarchar(400) NULL,
    ExcludeRegex    nvarchar(400) NULL,
    SkipForks       bit NOT NULL CONSTRAINT DF_OrgScan_SkipForks DEFAULT 1,
    StaleDays       int NOT NULL CONSTRAINT DF_OrgScan_StaleDays DEFAULT 183 CONSTRAINT CK_OrgScan_StaleDays CHECK (StaleDays BETWEEN 0 AND 3650),
    Verify          bit NOT NULL CONSTRAINT DF_OrgScan_Verify DEFAULT 1,
    Gate            bit NOT NULL CONSTRAINT DF_OrgScan_Gate DEFAULT 1,
    PushImages      bit NOT NULL CONSTRAINT DF_OrgScan_PushImages DEFAULT 1,
    UseAi           bit NOT NULL CONSTRAINT DF_OrgScan_UseAi DEFAULT 0,
    ScheduleDays    tinyint  NOT NULL CONSTRAINT DF_OrgScan_ScheduleDays DEFAULT 0 CONSTRAINT CK_OrgScan_ScheduleDays CHECK (ScheduleDays BETWEEN 0 AND 127),  -- Mon=1, Tue=2, ... Sun=64; 0: on demand only
    ScheduleMinute  smallint NOT NULL CONSTRAINT DF_OrgScan_ScheduleMinute DEFAULT 120 CONSTRAINT CK_OrgScan_ScheduleMinute CHECK (ScheduleMinute BETWEEN 0 AND 1439),  -- minutes after midnight UTC
    Enabled         bit NOT NULL CONSTRAINT DF_OrgScan_Enabled DEFAULT 1,
    NextRunAt       datetime2(0) NULL,
    CreatedAt       datetime2(0) NOT NULL CONSTRAINT DF_OrgScan_CreatedAt DEFAULT SYSUTCDATETIME()
);
GO
-- LLM-heavy mode (platform migrations and the sandbox tester ask the LLM as often as they need); also needs
-- UseAi and CONTAINERIZER_LLM_HEAVY on the worker (appliance.env CZ_LLM_HEAVY), off by default
IF COL_LENGTH(N'[${schema}].OrgScan', N'LlmHeavy') IS NULL
ALTER TABLE [${schema}].OrgScan ADD LlmHeavy bit NOT NULL CONSTRAINT DF_OrgScan_LlmHeavy DEFAULT 0;
GO
-- 19: how the scan asks the LLM: 'inline' (during the scan) or 'queued' (rules only during the scan; the
-- component reviews wait in the LLM queue, LlmJob, and their answers apply at the next scan)
IF COL_LENGTH(N'[${schema}].OrgScan', N'LlmMode') IS NULL
ALTER TABLE [${schema}].OrgScan ADD LlmMode nvarchar(10) NOT NULL CONSTRAINT DF_OrgScan_LlmMode DEFAULT N'inline'
    CONSTRAINT CK_OrgScan_LlmMode CHECK (LlmMode IN (N'inline', N'queued'));
GO
-- 26: whether repositories the scan finds for the first time start enabled (1: automatic, the scan decides) or
-- disabled (0: inserted with AdminState 'disabled' until an administrator enables them)
IF COL_LENGTH(N'[${schema}].OrgScan', N'NewReposEnabled') IS NULL
ALTER TABLE [${schema}].OrgScan ADD NewReposEnabled bit NOT NULL CONSTRAINT DF_OrgScan_NewReposEnabled DEFAULT 1;
GO
-- 27: how many repositories a full scan processes at the same time, each in its own process (org.py _run_parallel)
IF COL_LENGTH(N'[${schema}].OrgScan', N'Parallel') IS NULL
ALTER TABLE [${schema}].OrgScan ADD Parallel tinyint NOT NULL CONSTRAINT DF_OrgScan_Parallel DEFAULT 1
    CONSTRAINT CK_OrgScan_Parallel CHECK (Parallel BETWEEN 1 AND 8);
GO

-- One row per run of an organization scan: queued on schedule or with "Run now", claimed by a worker.
IF OBJECT_ID(N'[${schema}].OrgScanRun', N'U') IS NULL
CREATE TABLE [${schema}].OrgScanRun (
    RunId           int IDENTITY(1,1) NOT NULL CONSTRAINT PK_OrgScanRun PRIMARY KEY,
    ScanId          int NOT NULL CONSTRAINT FK_OrgScanRun_Scan REFERENCES [${schema}].OrgScan (ScanId),
    TriggeredBy     nvarchar(20)  NOT NULL CONSTRAINT CK_OrgScanRun_Trigger CHECK (TriggeredBy IN (N'schedule', N'manual')),
    RequestedBy     nvarchar(256) NULL,                 -- who pressed "Run now"
    RequestedAt     datetime2(0)  NOT NULL CONSTRAINT DF_OrgScanRun_RequestedAt DEFAULT SYSUTCDATETIME(),
    Status          nvarchar(20)  NOT NULL CONSTRAINT DF_OrgScanRun_Status DEFAULT N'queued'
                    CONSTRAINT CK_OrgScanRun_Status CHECK (Status IN (N'queued', N'running', N'succeeded', N'failed', N'cancelled')),
    CancelRequested bit NOT NULL CONSTRAINT DF_OrgScanRun_Cancel DEFAULT 0,
    CancelledBy     nvarchar(256) NULL,
    Worker          nvarchar(256) NULL,
    StartedAt       datetime2(0)  NULL,
    HeartbeatAt     datetime2(0)  NULL,
    FinishedAt      datetime2(0)  NULL,
    ImageTag        nvarchar(64)  NULL,
    ReposListed     int NULL,
    ReposTotal      int NULL,                           -- to process (after filters)
    ReposDone       int NULL,
    ReposNew        int NULL,                           -- found for the first time in this run
    ReposDeployed   int NULL,
    ReposSkipped    int NULL,
    ReposErrors     int NULL,
    CurrentRepo     nvarchar(400) NULL,
    Message         nvarchar(2000) NULL
);
GO
-- 32: what the run is doing right now, for its progress page (worker.py RunHooks.activity): JSON with the
-- repositories in progress and the step each one is on, the run's phase, and the seconds spent in each step
IF COL_LENGTH(N'[${schema}].OrgScanRun', N'Activity') IS NULL
ALTER TABLE [${schema}].OrgScanRun ADD Activity nvarchar(max) NULL;
GO
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'IX_OrgScanRun_Scan' AND object_id = OBJECT_ID(N'[${schema}].OrgScanRun'))
CREATE INDEX IX_OrgScanRun_Scan ON [${schema}].OrgScanRun (ScanId, RunId DESC) INCLUDE (Status);
GO
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'IX_OrgScanRun_Status' AND object_id = OBJECT_ID(N'[${schema}].OrgScanRun'))
CREATE INDEX IX_OrgScanRun_Status ON [${schema}].OrgScanRun (Status, RunId);
GO

-- Every repository an organization scan has listed. The scan keeps it current (new repositories are
-- added, ones the provider no longer lists get RemovedAt) and records why it skipped one (SkipStatus /
-- SkipReason: Dockerfile, no application code, stale, archived, ...). People set AdminState: NULL lets
-- the scan decide, 'enabled' processes it even when an automatic skip applies, 'disabled' never does.
IF OBJECT_ID(N'[${schema}].OrgRepository', N'U') IS NULL
CREATE TABLE [${schema}].OrgRepository (
    RepositoryId    int IDENTITY(1,1) NOT NULL CONSTRAINT PK_OrgRepository PRIMARY KEY,
    ScanId          int NOT NULL CONSTRAINT FK_OrgRepository_Scan REFERENCES [${schema}].OrgScan (ScanId),
    ProjectName     nvarchar(200) NOT NULL,            -- Azure DevOps project, GitLab subgroup, or _ (none)
    Name            nvarchar(200) NOT NULL,
    ExternalId      nvarchar(100) NULL,                -- the provider's id: follows renames
    CloneUrl        nvarchar(400) NOT NULL,
    WebUrl          nvarchar(400) NULL,
    RepositoryUrl   nvarchar(400) NULL,                -- as Application.RepositoryUrl, to link the results
    DefaultBranch   nvarchar(200) NULL,
    AppName         nvarchar(63)  NULL,                -- namespace / folder name in the sandbox
    LastActivityAt  datetime2(0)  NULL,
    FirstSeenAt     datetime2(0)  NOT NULL CONSTRAINT DF_OrgRepository_FirstSeenAt DEFAULT SYSUTCDATETIME(),
    FirstRunId      int NULL,
    LastSeenAt      datetime2(0)  NOT NULL CONSTRAINT DF_OrgRepository_LastSeenAt DEFAULT SYSUTCDATETIME(),
    RemovedAt       datetime2(0)  NULL,
    AdminState      nvarchar(10)  NULL CONSTRAINT CK_OrgRepository_AdminState CHECK (AdminState IN (N'enabled', N'disabled')),
    AdminNote       nvarchar(400) NULL,
    SkipStatus      nvarchar(40)  NULL,
    SkipReason      nvarchar(1000) NULL,
    LastStatus      nvarchar(40)  NULL,                -- deployed, no-a-components, skipped-*, disabled, error
    LastReason      nvarchar(1000) NULL,
    LastCommit      nvarchar(64)  NULL,
    LastCommitAt    datetime2(0)  NULL,
    LastRating      char(1)       NULL,
    LastScannedAt   datetime2(0)  NULL,
    LastRunId       int NULL,
    LastSeconds     decimal(9,1)  NULL,
    LastDetail      nvarchar(max) NULL,                -- JSON: deployed and excluded components, overridden skips
    Enabled AS (CAST(CASE WHEN AdminState = N'enabled' THEN 1 WHEN AdminState = N'disabled' THEN 0
                          WHEN SkipStatus IS NULL THEN 1 ELSE 0 END AS bit)),
    CONSTRAINT UQ_OrgRepository_Name UNIQUE (ScanId, ProjectName, Name)
);
GO

-- 28: a repository with several applications (a mono-repo): SplitPath is a folder pattern relative to the repository
-- ("scenarios/*"), set by an administrator; each folder it matches is assessed and deployed as its own application.
-- NULL: the whole repository is one application.
IF COL_LENGTH(N'[${schema}].OrgRepository', N'SplitPath') IS NULL
ALTER TABLE [${schema}].OrgRepository ADD SplitPath nvarchar(200) NULL;
GO
-- 68: what of the repository is not in use any more (disabledparts.py), set by an administrator: JSON, application folder
-- ("." for the whole repository) -> ["*"] (the whole folder) or the project paths of its disabled components.
IF COL_LENGTH(N'[${schema}].OrgRepository', N'DisabledParts') IS NULL
ALTER TABLE [${schema}].OrgRepository ADD DisabledParts nvarchar(max) NULL;
GO
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'IX_OrgRepository_Url' AND object_id = OBJECT_ID(N'[${schema}].OrgRepository'))
CREATE INDEX IX_OrgRepository_Url ON [${schema}].OrgRepository (RepositoryUrl) INCLUDE (AdminState, RemovedAt, ScanId, ProjectName);
GO

-- 17: the projects of an organization scan (Azure DevOps projects, GitLab subgroups; GitHub has none).
-- The scan adds the ones it lists and marks the ones it no longer lists. People set AdminState:
-- 'disabled' leaves every repository of the project out of the full scan and hides its results from
-- the results pages; NULL lets each repository's own setting decide.
IF OBJECT_ID(N'[${schema}].OrgProject', N'U') IS NULL
CREATE TABLE [${schema}].OrgProject (
    ProjectId       int IDENTITY(1,1) NOT NULL CONSTRAINT PK_OrgProject PRIMARY KEY,
    ScanId          int NOT NULL CONSTRAINT FK_OrgProject_Scan REFERENCES [${schema}].OrgScan (ScanId),
    Name            nvarchar(200) NOT NULL,             -- as OrgRepository.ProjectName
    FirstSeenAt     datetime2(0)  NOT NULL CONSTRAINT DF_OrgProject_FirstSeenAt DEFAULT SYSUTCDATETIME(),
    LastSeenAt      datetime2(0)  NOT NULL CONSTRAINT DF_OrgProject_LastSeenAt DEFAULT SYSUTCDATETIME(),
    RemovedAt       datetime2(0)  NULL,
    AdminState      nvarchar(10)  NULL CONSTRAINT CK_OrgProject_AdminState CHECK (AdminState IN (N'disabled')),
    AdminNote       nvarchar(400) NULL,
    CONSTRAINT UQ_OrgProject_Name UNIQUE (ScanId, Name)
);
GO

-- 17: discovery runs list the projects, repositories and latest commits only (no clone, no assessment)
IF COL_LENGTH(N'[${schema}].OrgScanRun', N'Kind') IS NULL
ALTER TABLE [${schema}].OrgScanRun ADD Kind nvarchar(20) NOT NULL CONSTRAINT DF_OrgScanRun_Kind DEFAULT N'full'
    CONSTRAINT CK_OrgScanRun_Kind CHECK (Kind IN (N'full', N'discovery'));
GO
-- 17: "Scan now" of chosen projects and repositories: JSON {"projects": [...], "repositories": ["project/name", ...]};
-- NULL: the whole organization
IF COL_LENGTH(N'[${schema}].OrgScanRun', N'Scope') IS NULL
ALTER TABLE [${schema}].OrgScanRun ADD Scope nvarchar(max) NULL CONSTRAINT CK_OrgScanRun_Scope CHECK (Scope IS NULL OR ISJSON(Scope) = 1);
GO

-- Every repository with its project's setting and whether the full scan processes it (Active): not removed,
-- not disabled by an administrator (itself or its project) and not skipped automatically, unless an
-- administrator enabled it. The admin pages read it.
CREATE OR ALTER VIEW [${schema}].vOrgRepository AS
SELECT r.RepositoryId, r.ScanId, r.ProjectName, r.Name, r.ExternalId, r.CloneUrl, r.WebUrl, r.RepositoryUrl,
       r.DefaultBranch, r.AppName, r.LastActivityAt, r.FirstSeenAt, r.FirstRunId, r.LastSeenAt, r.RemovedAt,
       r.AdminState, r.AdminNote, r.SkipStatus, r.SkipReason, r.LastStatus, r.LastReason, r.LastCommit, r.LastCommitAt,
       r.LastRating, r.LastScannedAt, r.LastRunId, r.LastSeconds, r.LastDetail, r.Enabled, r.SplitPath,
       p.ProjectId, p.AdminState AS ProjectState, p.AdminNote AS ProjectNote,
       COALESCE(r.LastCommitAt, r.LastActivityAt) AS LatestCommitAt,
       CAST(CASE WHEN r.RemovedAt IS NULL AND r.Enabled = 1 AND p.AdminState IS NULL THEN 1 ELSE 0 END AS bit) AS Active
FROM [${schema}].OrgRepository r
LEFT JOIN [${schema}].OrgProject p ON p.ScanId = r.ScanId AND p.Name = r.ProjectName;
GO

-- Repositories an administrator disabled, by themselves or through their project. Their applications
-- are left out of the results pages (the views below); the admin pages still show them.
CREATE OR ALTER VIEW [${schema}].vDisabledRepositoryUrl AS
SELECT DISTINCT r.RepositoryUrl
FROM [${schema}].OrgRepository r
LEFT JOIN [${schema}].OrgProject p ON p.ScanId = r.ScanId AND p.Name = r.ProjectName
WHERE r.RemovedAt IS NULL AND r.RepositoryUrl IS NOT NULL
  AND (r.AdminState = N'disabled' OR p.AdminState = N'disabled');
GO
-- Applications that are a disabled folder of a repository split into applications (68): hidden in the same way.
CREATE OR ALTER VIEW [${schema}].vDisabledApplication AS
SELECT DISTINCT a.ApplicationId
FROM [${schema}].OrgRepository r
JOIN [${schema}].Application a ON a.RepositoryUrl = r.RepositoryUrl
CROSS APPLY OPENJSON(CASE WHEN ISJSON(r.DisabledParts) = 1 THEN r.DisabledParts END) f
CROSS APPLY OPENJSON(CASE WHEN f.type = 4 THEN f.value END) c
WHERE r.RemovedAt IS NULL AND r.SplitPath IS NOT NULL AND c.value = N'*'
  AND f.[key] COLLATE DATABASE_DEFAULT = a.SourcePath COLLATE DATABASE_DEFAULT;
GO

-- Latest assessment of every application, with its product and business unit ("(not assigned)" when
-- nobody has mapped it yet). This is what the web UI reads. Applications people hid (Retired) and the
-- ones whose repository or project an administrator disabled for the organization scans are left out.
CREATE OR ALTER VIEW [${schema}].vApplicationLatest AS
SELECT a.ApplicationId,
       COALESCE(a.DisplayName, a.Name) AS ApplicationName,
       a.Name AS ScanName, a.Description, a.Owner, a.RepositoryUrl, a.SourcePath,
       p.ProductId, p.Name AS ProductName, p.Owner AS ProductOwner, p.InfoUrl AS ProductInfoUrl,
       bu.BusinessUnitId, bu.Name AS BusinessUnitName, bu.Owner AS BusinessUnitOwner,
       x.AssessmentId, x.AssessedAt, x.Rating, r.Title AS RatingTitle, r.Description AS RatingDescription,
       x.Score, x.Confidence, x.Summary, x.Verified, x.SourceCommit, x.SourceBranch, a.Tags,
       a.Telemetry, a.TelemetryState
FROM [${schema}].Application a
CROSS APPLY (SELECT TOP (1) * FROM [${schema}].ApplicationAssessment aa
             WHERE aa.ApplicationId = a.ApplicationId
             ORDER BY aa.AssessedAt DESC, aa.AssessmentId DESC) x
JOIN [${schema}].Rating r ON r.Rating = x.Rating
LEFT JOIN [${schema}].Product p ON p.ProductId = a.ProductId
LEFT JOIN [${schema}].BusinessUnit bu ON bu.BusinessUnitId = p.BusinessUnitId
WHERE a.Retired = 0
  AND NOT EXISTS (SELECT 1 FROM [${schema}].vDisabledRepositoryUrl h WHERE h.RepositoryUrl = a.RepositoryUrl)
  AND NOT EXISTS (SELECT 1 FROM [${schema}].vDisabledApplication h WHERE h.ApplicationId = a.ApplicationId);
GO

CREATE OR ALTER VIEW [${schema}].vComponentLatest AS
SELECT l.ApplicationId, l.ApplicationName, l.ProductName, l.BusinessUnitName, l.AssessmentId,
       c.ComponentId, c.Name AS ComponentName, c.ProjectPath,
       ca.Role, ca.Tier, ca.TargetFramework, ca.Verdict, ca.VerdictText, ca.Score,
       ca.Confidence, ca.WindowsContainerOk, ca.VerifyStatus, ca.VerifyDetail
FROM [${schema}].vApplicationLatest l
JOIN [${schema}].ComponentAssessment ca ON ca.AssessmentId = l.AssessmentId
JOIN [${schema}].Component c ON c.ComponentId = ca.ComponentId;
GO

CREATE OR ALTER VIEW [${schema}].vFindingLatest AS
SELECT l.ApplicationId, l.ApplicationName, l.AssessmentId, f.ComponentId, c.Name AS ComponentName,
       f.FindingId, f.RuleId, f.Severity, f.RuleSeverity, f.Category, f.Title, f.Why, f.Fix,
       f.Via, f.OnlyCommands, f.Evidence, f.Refs, f.Source
FROM [${schema}].vApplicationLatest l
JOIN [${schema}].Finding f ON f.AssessmentId = l.AssessmentId
LEFT JOIN [${schema}].Component c ON c.ComponentId = f.ComponentId;
GO

-- Every scan of every application (not only the latest), with the application's current product and
-- business unit and how many distinct obstacles that scan found. The trends page of the web UI reads it.
CREATE OR ALTER VIEW [${schema}].vAssessmentHistory AS
SELECT aa.AssessmentId, aa.ApplicationId, COALESCE(a.DisplayName, a.Name) AS ApplicationName,
       p.ProductId, p.Name AS ProductName, bu.BusinessUnitId, bu.Name AS BusinessUnitName,
       aa.AssessedAt, aa.Rating, aa.Score, aa.Verified,
       COALESCE(f.Blockers, 0) AS Blockers, COALESCE(f.Rewrites, 0) AS Rewrites
FROM [${schema}].ApplicationAssessment aa
JOIN [${schema}].Application a ON a.ApplicationId = aa.ApplicationId
LEFT JOIN [${schema}].Product p ON p.ProductId = a.ProductId
LEFT JOIN [${schema}].BusinessUnit bu ON bu.BusinessUnitId = p.BusinessUnitId
OUTER APPLY (SELECT COUNT(DISTINCT CASE WHEN x.Severity = 'blocker' THEN x.RuleId END) AS Blockers,
                    COUNT(DISTINCT CASE WHEN x.Severity = 'rewrite' THEN x.RuleId END) AS Rewrites
             FROM [${schema}].Finding x
             WHERE x.AssessmentId = aa.AssessmentId AND x.Severity IN ('blocker', 'rewrite')) f
WHERE a.Retired = 0
  AND NOT EXISTS (SELECT 1 FROM [${schema}].vDisabledRepositoryUrl h WHERE h.RepositoryUrl = a.RepositoryUrl)
  AND NOT EXISTS (SELECT 1 FROM [${schema}].vDisabledApplication h WHERE h.ApplicationId = a.ApplicationId);
GO

CREATE OR ALTER VIEW [${schema}].vComponentMigrationLatest AS
SELECT l.ApplicationId, l.ApplicationName, l.AssessmentId, m.ComponentId, c.Name AS ComponentName, c.ProjectPath,
       m.Outcome, m.ItemCount, m.PlanJson, m.AgentPrompt
FROM [${schema}].vApplicationLatest l
JOIN [${schema}].ComponentMigration m ON m.AssessmentId = l.AssessmentId
JOIN [${schema}].Component c ON c.ComponentId = m.ComponentId;
GO

-- The latest sandbox check of every application (one row per component it had deployed then; the
-- rows of one check share CheckedAt), without the log tail. The application page reads it.
-- Sandbox IdP registrations of the latest assessment (with any) of each application. The application page reads it.
CREATE OR ALTER VIEW [${schema}].vSandboxIdpLatest AS
SELECT aa.ApplicationId, x.ComponentId, c.Name AS ComponentName, x.WrittenAt, x.Protocol, x.IdpUrl, x.AppUrl,
       x.Identifier, x.MetadataUrl, x.Settings, x.Notes
FROM [${schema}].SandboxIdpClient x
JOIN [${schema}].ApplicationAssessment aa ON aa.AssessmentId = x.AssessmentId
JOIN [${schema}].Component c ON c.ComponentId = x.ComponentId
WHERE x.AssessmentId = (SELECT MAX(y.AssessmentId) FROM [${schema}].SandboxIdpClient y
                        JOIN [${schema}].ApplicationAssessment ya ON ya.AssessmentId = y.AssessmentId
                        WHERE ya.ApplicationId = aa.ApplicationId);
GO
CREATE OR ALTER VIEW [${schema}].vSandboxLatest AS
SELECT x.ApplicationId, x.ComponentId, c.Name AS ComponentName, x.CheckedAt, x.Status, x.Reason, x.GitOps,
       x.Namespace, x.Workloads, x.ImageRef, x.Revision, x.Ready, x.Restarts, x.RuleId, x.Outcome, x.Diagnosis, x.Events,
       x.Url, x.UrlCheck
FROM (SELECT s.*, MAX(s.CheckedAt) OVER (PARTITION BY s.ApplicationId) AS LastCheck,
             ROW_NUMBER() OVER (PARTITION BY s.ApplicationId, s.ComponentId, s.CheckedAt ORDER BY s.CheckId DESC) AS n
      FROM [${schema}].SandboxCheck s) x
JOIN [${schema}].Application a ON a.ApplicationId = x.ApplicationId
LEFT JOIN [${schema}].Component c ON c.ComponentId = x.ComponentId
WHERE x.CheckedAt = x.LastCheck AND x.n = 1 AND a.Retired = 0
  AND NOT EXISTS (SELECT 1 FROM [${schema}].vDisabledRepositoryUrl h WHERE h.RepositoryUrl = a.RepositoryUrl)
  AND NOT EXISTS (SELECT 1 FROM [${schema}].vDisabledApplication h WHERE h.ApplicationId = a.ApplicationId);
GO

-- Applications nobody has mapped to a product yet, and products without a business unit.
CREATE OR ALTER VIEW [${schema}].vUnmapped AS
SELECT N'Application' AS Kind, a.ApplicationId AS Id, COALESCE(a.DisplayName, a.Name) AS Name, a.RepositoryUrl AS Detail
FROM [${schema}].Application a WHERE a.ProductId IS NULL AND a.Retired = 0
  AND NOT EXISTS (SELECT 1 FROM [${schema}].vDisabledRepositoryUrl h WHERE h.RepositoryUrl = a.RepositoryUrl)
  AND NOT EXISTS (SELECT 1 FROM [${schema}].vDisabledApplication h WHERE h.ApplicationId = a.ApplicationId)
UNION ALL
SELECT N'Product', p.ProductId, p.Name, NULL FROM [${schema}].Product p WHERE p.BusinessUnitId IS NULL;
GO

-- Queue a run of an organization scan, unless one is already queued or running. Returns the RunId
-- (0 when the scan is disabled or busy). The admin pages call it for "Run now" and "Discover", the
-- worker on schedule (always a full scan). @Kind: 'full' or 'discovery'.
CREATE OR ALTER PROCEDURE [${schema}].QueueOrgScanRun @ScanId int, @TriggeredBy nvarchar(20), @Kind nvarchar(20) = N'full',
    @Scope nvarchar(max) = NULL
AS
BEGIN
    SET NOCOUNT ON; SET XACT_ABORT ON;
    DECLARE @id int = 0;
    BEGIN TRANSACTION;
    -- an administrator's Scan now of some repositories (a scope) queues next to the scan's other runs (the worker
    -- runs those in parallel), unless the same one is still waiting; any other run waits for none to be on
    IF EXISTS (SELECT 1 FROM [${schema}].OrgScan WITH (UPDLOCK, HOLDLOCK) WHERE ScanId = @ScanId AND Enabled = 1)
       AND ((@TriggeredBy = N'manual' AND @Scope IS NOT NULL
             AND NOT EXISTS (SELECT 1 FROM [${schema}].OrgScanRun WITH (UPDLOCK, HOLDLOCK)
                             WHERE ScanId = @ScanId AND Status = N'queued' AND TriggeredBy = N'manual'
                               AND Kind = @Kind AND Scope = @Scope))
            OR NOT EXISTS (SELECT 1 FROM [${schema}].OrgScanRun WITH (UPDLOCK, HOLDLOCK)
                           WHERE ScanId = @ScanId AND Status IN (N'queued', N'running')))
    BEGIN
        INSERT [${schema}].OrgScanRun (ScanId, TriggeredBy, RequestedBy, Kind, Scope)
        SELECT @ScanId, @TriggeredBy, CASE WHEN @TriggeredBy = N'manual' THEN w.ChangedBy END, @Kind, @Scope
        FROM [${schema}].fnAuditWho() w;
        SET @id = SCOPE_IDENTITY();
    END
    COMMIT;
    SELECT @id AS RunId;
END;
GO

-- Cancel a run: a queued one at once, a running one after the repository it is on.
CREATE OR ALTER PROCEDURE [${schema}].CancelOrgScanRun @RunId int
AS
BEGIN
    SET NOCOUNT ON;
    DECLARE @who nvarchar(256) = (SELECT ChangedBy FROM [${schema}].fnAuditWho());
    UPDATE [${schema}].OrgScanRun
    SET Status = CASE WHEN Status = N'queued' THEN N'cancelled' ELSE Status END,
        FinishedAt = CASE WHEN Status = N'queued' THEN SYSUTCDATETIME() ELSE FinishedAt END,
        CancelRequested = 1, CancelledBy = @who
    WHERE RunId = @RunId AND Status IN (N'queued', N'running');
    SELECT @@ROWCOUNT AS Cancelled;
END;
GO

CREATE OR ALTER TRIGGER [${schema}].trOrgScanAudit ON [${schema}].OrgScan
AFTER INSERT, UPDATE, DELETE AS
BEGIN
    SET NOCOUNT ON;
    INSERT [${schema}].AuditLog (ChangedBy, ChangedByName, Via, TableName, RowId, RowName, Action, OldValues, NewValues)
    SELECT w.ChangedBy, w.ChangedByName, w.Via, N'OrgScan', COALESCE(i.ScanId, d.ScanId), COALESCE(i.Name, d.Name),
           CASE WHEN d.ScanId IS NULL THEN N'insert' WHEN i.ScanId IS NULL THEN N'delete' ELSE N'update' END,
           CASE WHEN d.ScanId IS NOT NULL THEN (SELECT d.Name, d.Provider, d.Organization, d.ApiUrl, d.TokenEnv, d.Registry,
                d.OutputRepo, d.OutputBranch, d.OutputTokenEnv, d.ImagePullSecret, d.IncludeRegex, d.ExcludeRegex, d.SkipForks,
                d.StaleDays, d.Verify, d.Gate, d.PushImages, d.UseAi, d.LlmHeavy, d.LlmMode, d.ScheduleDays, d.ScheduleMinute, d.Enabled, d.NewReposEnabled, d.Parallel
                FOR JSON PATH, WITHOUT_ARRAY_WRAPPER, INCLUDE_NULL_VALUES) END,
           CASE WHEN i.ScanId IS NOT NULL THEN (SELECT i.Name, i.Provider, i.Organization, i.ApiUrl, i.TokenEnv, i.Registry,
                i.OutputRepo, i.OutputBranch, i.OutputTokenEnv, i.ImagePullSecret, i.IncludeRegex, i.ExcludeRegex, i.SkipForks,
                i.StaleDays, i.Verify, i.Gate, i.PushImages, i.UseAi, i.LlmHeavy, i.LlmMode, i.ScheduleDays, i.ScheduleMinute, i.Enabled, i.NewReposEnabled, i.Parallel
                FOR JSON PATH, WITHOUT_ARRAY_WRAPPER, INCLUDE_NULL_VALUES) END
    FROM inserted i FULL OUTER JOIN deleted d ON d.ScanId = i.ScanId
    CROSS JOIN [${schema}].fnAuditWho() w
    WHERE d.ScanId IS NULL OR i.ScanId IS NULL
       OR EXISTS (SELECT i.Name, i.Provider, i.Organization, i.ApiUrl, i.TokenEnv, i.Registry, i.OutputRepo, i.OutputBranch,
                         i.OutputTokenEnv, i.ImagePullSecret, i.IncludeRegex, i.ExcludeRegex, i.SkipForks, i.StaleDays,
                         i.Verify, i.Gate, i.PushImages, i.UseAi, i.LlmHeavy, i.LlmMode, i.ScheduleDays, i.ScheduleMinute, i.Enabled, i.NewReposEnabled, i.Parallel
                  EXCEPT SELECT d.Name, d.Provider, d.Organization, d.ApiUrl, d.TokenEnv, d.Registry, d.OutputRepo, d.OutputBranch,
                         d.OutputTokenEnv, d.ImagePullSecret, d.IncludeRegex, d.ExcludeRegex, d.SkipForks, d.StaleDays,
                         d.Verify, d.Gate, d.PushImages, d.UseAi, d.LlmHeavy, d.LlmMode, d.ScheduleDays, d.ScheduleMinute, d.Enabled, d.NewReposEnabled, d.Parallel);
END;
GO

-- Repositories: found by a scan, enabled/disabled by people, automatic skips that start or stop applying,
-- and leaving the organization. Routine per-run columns (LastStatus, LastCommit, ...) are not logged.
CREATE OR ALTER TRIGGER [${schema}].trOrgRepositoryAudit ON [${schema}].OrgRepository
AFTER INSERT, UPDATE, DELETE AS
BEGIN
    SET NOCOUNT ON;
    INSERT [${schema}].AuditLog (ChangedBy, ChangedByName, Via, TableName, RowId, RowName, Action, OldValues, NewValues)
    SELECT w.ChangedBy, w.ChangedByName, w.Via, N'OrgRepository', COALESCE(i.RepositoryId, d.RepositoryId),
           COALESCE(CASE WHEN i.ProjectName = N'_' THEN i.Name ELSE i.ProjectName + N'/' + i.Name END,
                    CASE WHEN d.ProjectName = N'_' THEN d.Name ELSE d.ProjectName + N'/' + d.Name END),
           CASE WHEN d.RepositoryId IS NULL THEN N'insert' WHEN i.RepositoryId IS NULL THEN N'delete' ELSE N'update' END,
           CASE WHEN d.RepositoryId IS NOT NULL THEN (SELECT COALESCE(d.AdminState, N'automatic') AS Setting, d.AdminNote AS Note,
                COALESCE(d.SplitPath, N'whole repository') AS Applications, d.SkipReason AS Skipped, CAST(CASE WHEN d.RemovedAt IS NULL THEN 0 ELSE 1 END AS bit) AS Removed,
                (SELECT s.Name FROM [${schema}].OrgScan s WHERE s.ScanId = d.ScanId) AS OrgScan
                FOR JSON PATH, WITHOUT_ARRAY_WRAPPER, INCLUDE_NULL_VALUES) END,
           CASE WHEN i.RepositoryId IS NOT NULL THEN (SELECT COALESCE(i.AdminState, N'automatic') AS Setting, i.AdminNote AS Note,
                COALESCE(i.SplitPath, N'whole repository') AS Applications, i.SkipReason AS Skipped, CAST(CASE WHEN i.RemovedAt IS NULL THEN 0 ELSE 1 END AS bit) AS Removed,
                (SELECT s.Name FROM [${schema}].OrgScan s WHERE s.ScanId = i.ScanId) AS OrgScan
                FOR JSON PATH, WITHOUT_ARRAY_WRAPPER, INCLUDE_NULL_VALUES) END
    FROM inserted i FULL OUTER JOIN deleted d ON d.RepositoryId = i.RepositoryId
    CROSS JOIN [${schema}].fnAuditWho() w
    WHERE d.RepositoryId IS NULL OR i.RepositoryId IS NULL
       OR EXISTS (SELECT i.AdminState, i.AdminNote, i.SkipStatus, i.SkipReason, CASE WHEN i.RemovedAt IS NULL THEN 0 ELSE 1 END,
                         i.ProjectName, i.Name, i.SplitPath
                  EXCEPT SELECT d.AdminState, d.AdminNote, d.SkipStatus, d.SkipReason, CASE WHEN d.RemovedAt IS NULL THEN 0 ELSE 1 END,
                         d.ProjectName, d.Name, d.SplitPath);
END;
GO

-- Projects: found by a scan, disabled or enabled again by people, and leaving the organization (with the product: 50,
-- below, once its columns exist).
CREATE OR ALTER TRIGGER [${schema}].trOrgProjectAudit ON [${schema}].OrgProject
AFTER INSERT, UPDATE, DELETE AS
BEGIN
    SET NOCOUNT ON;
    INSERT [${schema}].AuditLog (ChangedBy, ChangedByName, Via, TableName, RowId, RowName, Action, OldValues, NewValues)
    SELECT w.ChangedBy, w.ChangedByName, w.Via, N'OrgProject', COALESCE(i.ProjectId, d.ProjectId), COALESCE(i.Name, d.Name),
           CASE WHEN d.ProjectId IS NULL THEN N'insert' WHEN i.ProjectId IS NULL THEN N'delete' ELSE N'update' END,
           CASE WHEN d.ProjectId IS NOT NULL THEN (SELECT COALESCE(d.AdminState, N'enabled') AS Setting, d.AdminNote AS Note,
                CAST(CASE WHEN d.RemovedAt IS NULL THEN 0 ELSE 1 END AS bit) AS Removed,
                (SELECT s.Name FROM [${schema}].OrgScan s WHERE s.ScanId = d.ScanId) AS OrgScan
                FOR JSON PATH, WITHOUT_ARRAY_WRAPPER, INCLUDE_NULL_VALUES) END,
           CASE WHEN i.ProjectId IS NOT NULL THEN (SELECT COALESCE(i.AdminState, N'enabled') AS Setting, i.AdminNote AS Note,
                CAST(CASE WHEN i.RemovedAt IS NULL THEN 0 ELSE 1 END AS bit) AS Removed,
                (SELECT s.Name FROM [${schema}].OrgScan s WHERE s.ScanId = i.ScanId) AS OrgScan
                FOR JSON PATH, WITHOUT_ARRAY_WRAPPER, INCLUDE_NULL_VALUES) END
    FROM inserted i FULL OUTER JOIN deleted d ON d.ProjectId = i.ProjectId
    CROSS JOIN [${schema}].fnAuditWho() w
    WHERE d.ProjectId IS NULL OR i.ProjectId IS NULL
       OR EXISTS (SELECT i.AdminState, i.AdminNote, CASE WHEN i.RemovedAt IS NULL THEN 0 ELSE 1 END
                  EXCEPT SELECT d.AdminState, d.AdminNote, CASE WHEN d.RemovedAt IS NULL THEN 0 ELSE 1 END);
END;
GO

CREATE OR ALTER TRIGGER [${schema}].trDevDatabaseAudit ON [${schema}].DevDatabase
AFTER INSERT, UPDATE, DELETE AS
BEGIN
    SET NOCOUNT ON;
    INSERT [${schema}].AuditLog (ChangedBy, ChangedByName, Via, TableName, RowId, RowName, Action, OldValues, NewValues)
    SELECT w.ChangedBy, w.ChangedByName, w.Via, N'DevDatabase', COALESCE(i.ApplicationId, d.ApplicationId),
           (SELECT COALESCE(a.DisplayName, a.Name) FROM [${schema}].Application a
            WHERE a.ApplicationId = COALESCE(i.ApplicationId, d.ApplicationId)),
           CASE WHEN d.DevDatabaseId IS NULL THEN N'insert' WHEN i.DevDatabaseId IS NULL THEN N'delete' ELSE N'update' END,
           CASE WHEN d.DevDatabaseId IS NOT NULL THEN (SELECT d.Engine, d.DatabaseName, d.FileName, d.SizeBytes, d.Sha256,
                CONVERT(char(64), HASHBYTES('SHA2_256', COALESCE(d.Prompt, N'')), 2) AS PromptSha256
                FOR JSON PATH, WITHOUT_ARRAY_WRAPPER, INCLUDE_NULL_VALUES) END,
           CASE WHEN i.DevDatabaseId IS NOT NULL THEN (SELECT i.Engine, i.DatabaseName, i.FileName, i.SizeBytes, i.Sha256,
                CONVERT(char(64), HASHBYTES('SHA2_256', COALESCE(i.Prompt, N'')), 2) AS PromptSha256
                FOR JSON PATH, WITHOUT_ARRAY_WRAPPER, INCLUDE_NULL_VALUES) END
    FROM inserted i FULL OUTER JOIN deleted d ON d.DevDatabaseId = i.DevDatabaseId
    CROSS JOIN [${schema}].fnAuditWho() w;
END;
GO

-- Rule review decisions (and new candidates) in the change history; SeenCount and claims are not logged.
CREATE OR ALTER TRIGGER [${schema}].trRuleCandidateAudit ON [${schema}].RuleCandidate
AFTER INSERT, UPDATE, DELETE AS
BEGIN
    SET NOCOUNT ON;
    INSERT [${schema}].AuditLog (ChangedBy, ChangedByName, Via, TableName, RowId, RowName, Action, OldValues, NewValues)
    SELECT w.ChangedBy, w.ChangedByName, w.Via, N'RuleCandidate', COALESCE(i.CandidateId, d.CandidateId),
           LEFT(COALESCE(i.RuleId, d.RuleId), 200),
           CASE WHEN d.CandidateId IS NULL THEN N'insert' WHEN i.CandidateId IS NULL THEN N'delete' ELSE N'update' END,
           CASE WHEN d.CandidateId IS NOT NULL THEN (SELECT d.Kind, d.Title, d.Status, d.ReviewNote, d.AppliedAs, d.PullRequestUrl
                FOR JSON PATH, WITHOUT_ARRAY_WRAPPER, INCLUDE_NULL_VALUES) END,
           CASE WHEN i.CandidateId IS NOT NULL THEN (SELECT i.Kind, i.Title, i.Status, i.ReviewNote, i.AppliedAs, i.PullRequestUrl,
                CAST(CASE WHEN i.FinalYaml IS NOT NULL AND i.FinalYaml <> i.RuleYaml THEN 1 ELSE 0 END AS bit) AS Edited
                FOR JSON PATH, WITHOUT_ARRAY_WRAPPER, INCLUDE_NULL_VALUES) END
    FROM inserted i FULL OUTER JOIN deleted d ON d.CandidateId = i.CandidateId
    CROSS JOIN [${schema}].fnAuditWho() w
    WHERE d.CandidateId IS NULL OR i.CandidateId IS NULL
       OR EXISTS (SELECT i.Status, i.ReviewNote, i.AppliedAs, i.PullRequestUrl
                  EXCEPT SELECT d.Status, d.ReviewNote, d.AppliedAs, d.PullRequestUrl);
END;
GO

-- Source control tokens (Admin → Source control, credentials.py): a read-only token for each organization
-- the scans may read (Purpose read, Scope: the organization / group / collection), and a write token for
-- each output repository (Purpose write, Scope: the repository URL). An organization without a read token
-- is never scanned. TokenSealed is sealed for the scan worker's public key: the web UI can seal a token
-- but not open it, the admin role is not granted SELECT on it, and it is never copied to AuditLog (only
-- when it was replaced, TokenSetAt). The worker records when and how it last used a token. Purpose llm is
-- the LLM the scans ask (Provider anthropic: the Claude API, openai: an OpenAI-compatible server; ApiUrl,
-- Model, and its key in TokenSealed, sealed as an empty string when the server needs none).
IF OBJECT_ID(N'[${schema}].SourceCredential', N'U') IS NULL
CREATE TABLE [${schema}].SourceCredential (
    CredentialId  int IDENTITY(1,1) NOT NULL CONSTRAINT PK_SourceCredential PRIMARY KEY,
    Purpose       nvarchar(10)  NOT NULL CONSTRAINT CK_SourceCredential_Purpose CHECK (Purpose IN (N'read', N'write', N'llm')),
    Provider      nvarchar(20)  NOT NULL CONSTRAINT CK_SourceCredential_Provider CHECK (Provider IN (N'azure-devops', N'github', N'gitlab', N'anthropic', N'openai')),
    ApiUrl        nvarchar(400) NULL,
    Host          nvarchar(255) NOT NULL,
    Scope         nvarchar(400) NOT NULL,
    Model         nvarchar(200) NULL,
    Note          nvarchar(400) NULL,
    Enabled       bit NOT NULL CONSTRAINT DF_SourceCredential_Enabled DEFAULT 1,
    ExpiresOn     date NULL,
    TokenSealed   varchar(max) NOT NULL,
    KeyId         char(16) NOT NULL,
    TokenSetAt    datetime2(0) NOT NULL CONSTRAINT DF_SourceCredential_TokenSetAt DEFAULT SYSUTCDATETIME(),
    TokenSetBy    nvarchar(256) NOT NULL,
    CreatedAt     datetime2(0) NOT NULL CONSTRAINT DF_SourceCredential_CreatedAt DEFAULT SYSUTCDATETIME(),
    LastUsedAt    datetime2(0) NULL,
    LastResult    nvarchar(1000) NULL,
    CONSTRAINT CK_SourceCredential_ApiUrl CHECK ((ApiUrl LIKE N'https://_%' OR (Purpose = N'llm' AND ApiUrl LIKE N'http://_%'))
                                                 AND ApiUrl NOT LIKE N'%[<>"'' ]%'),
    CONSTRAINT CK_SourceCredential_Kind CHECK (
        (Purpose = N'read' AND Provider IN (N'azure-devops', N'github', N'gitlab'))
        OR (Purpose = N'write' AND Provider IN (N'azure-devops', N'github', N'gitlab') AND Scope LIKE N'https://_%' AND ApiUrl IS NULL)
        OR (Purpose = N'llm' AND Provider IN (N'anthropic', N'openai') AND Scope = N'llm' AND Model IS NOT NULL)),
    CONSTRAINT UQ_SourceCredential UNIQUE (Purpose, Provider, Host, Scope)
);
GO
-- 30: several LLMs at once (Purpose llm): the LLM queue gives each job to the first LLM in LlmOrder that takes its
-- size (estimated input tokens up to LlmMaxTokens; 0: any) and has a free request (LlmParallel at once); the scans
-- that ask directly use the first one
IF COL_LENGTH(N'[${schema}].SourceCredential', N'LlmOrder') IS NULL
    ALTER TABLE [${schema}].SourceCredential ADD LlmOrder int NOT NULL CONSTRAINT DF_SourceCredential_LlmOrder DEFAULT 10
        CONSTRAINT CK_SourceCredential_LlmOrder CHECK (LlmOrder BETWEEN 0 AND 1000);
GO
IF COL_LENGTH(N'[${schema}].SourceCredential', N'LlmMaxTokens') IS NULL
    ALTER TABLE [${schema}].SourceCredential ADD LlmMaxTokens int NOT NULL CONSTRAINT DF_SourceCredential_LlmMaxTokens DEFAULT 0
        CONSTRAINT CK_SourceCredential_LlmMaxTokens CHECK (LlmMaxTokens BETWEEN 0 AND 10000000);
GO
IF COL_LENGTH(N'[${schema}].SourceCredential', N'LlmParallel') IS NULL
BEGIN
    ALTER TABLE [${schema}].SourceCredential ADD LlmParallel int NOT NULL CONSTRAINT DF_SourceCredential_LlmParallel DEFAULT 1
        CONSTRAINT CK_SourceCredential_LlmParallel CHECK (LlmParallel BETWEEN 1 AND 64);
    -- the registered LLM keeps the parallel requests the LLM queue was set to
    IF OBJECT_ID(N'[${schema}].LlmQueueSettings', N'U') IS NOT NULL
        EXEC (N'UPDATE c SET LlmParallel = s.Parallel FROM [${schema}].SourceCredential c
                CROSS JOIN [${schema}].LlmQueueSettings s WHERE c.Purpose = N''llm'' AND s.SettingsId = 1');
END;
GO

-- 44: package feeds (Purpose feed, Provider nuget / npm / maven): a token for the builds of scanned code, sent by the
-- worker's feed proxy with the requests under the feed's URL (Scope), with FeedUser when the feed wants a user name
IF COL_LENGTH(N'[${schema}].SourceCredential', N'FeedUser') IS NULL
    ALTER TABLE [${schema}].SourceCredential ADD FeedUser nvarchar(200) NULL;
GO
-- 47: a NuGet feed's source names (`name[, name] = source URL` lines): the build adds the sources a repository's
-- packageSourceMapping names but does not define (nugetsources.py)
IF COL_LENGTH(N'[${schema}].SourceCredential', N'NuGetSources') IS NULL
    ALTER TABLE [${schema}].SourceCredential ADD NuGetSources nvarchar(2000) NULL;
GO
IF EXISTS (SELECT 1 FROM sys.check_constraints WHERE name = N'CK_SourceCredential_Purpose'
           AND parent_object_id = OBJECT_ID(N'[${schema}].SourceCredential') AND definition NOT LIKE N'%feed%')
    ALTER TABLE [${schema}].SourceCredential DROP CONSTRAINT CK_SourceCredential_Purpose;
GO
IF NOT EXISTS (SELECT 1 FROM sys.check_constraints WHERE name = N'CK_SourceCredential_Purpose'
               AND parent_object_id = OBJECT_ID(N'[${schema}].SourceCredential'))
    ALTER TABLE [${schema}].SourceCredential ADD CONSTRAINT CK_SourceCredential_Purpose
        CHECK (Purpose IN (N'read', N'write', N'llm', N'feed'));
GO
IF EXISTS (SELECT 1 FROM sys.check_constraints WHERE name = N'CK_SourceCredential_Provider'
           AND parent_object_id = OBJECT_ID(N'[${schema}].SourceCredential') AND definition NOT LIKE N'%nuget%')
    ALTER TABLE [${schema}].SourceCredential DROP CONSTRAINT CK_SourceCredential_Provider;
GO
IF NOT EXISTS (SELECT 1 FROM sys.check_constraints WHERE name = N'CK_SourceCredential_Provider'
               AND parent_object_id = OBJECT_ID(N'[${schema}].SourceCredential'))
    ALTER TABLE [${schema}].SourceCredential ADD CONSTRAINT CK_SourceCredential_Provider
        CHECK (Provider IN (N'azure-devops', N'github', N'gitlab', N'anthropic', N'openai', N'nuget', N'npm', N'maven'));
GO
IF EXISTS (SELECT 1 FROM sys.check_constraints WHERE name = N'CK_SourceCredential_Kind'
           AND parent_object_id = OBJECT_ID(N'[${schema}].SourceCredential') AND definition NOT LIKE N'%feed%')
    ALTER TABLE [${schema}].SourceCredential DROP CONSTRAINT CK_SourceCredential_Kind;
GO
IF NOT EXISTS (SELECT 1 FROM sys.check_constraints WHERE name = N'CK_SourceCredential_Kind'
               AND parent_object_id = OBJECT_ID(N'[${schema}].SourceCredential'))
    ALTER TABLE [${schema}].SourceCredential ADD CONSTRAINT CK_SourceCredential_Kind CHECK (
        (Purpose = N'read' AND Provider IN (N'azure-devops', N'github', N'gitlab'))
        OR (Purpose = N'write' AND Provider IN (N'azure-devops', N'github', N'gitlab') AND Scope LIKE N'https://_%' AND ApiUrl IS NULL)
        OR (Purpose = N'llm' AND Provider IN (N'anthropic', N'openai') AND Scope = N'llm' AND Model IS NOT NULL)
        OR (Purpose = N'feed' AND Provider IN (N'nuget', N'npm', N'maven') AND Scope LIKE N'https://_%' AND ApiUrl IS NULL
            AND Scope NOT LIKE N'%[<>"'' ?#]%'));
GO

CREATE OR ALTER TRIGGER [${schema}].trSourceCredentialAudit ON [${schema}].SourceCredential
AFTER INSERT, UPDATE, DELETE AS
BEGIN
    SET NOCOUNT ON;
    INSERT [${schema}].AuditLog (ChangedBy, ChangedByName, Via, TableName, RowId, RowName, Action, OldValues, NewValues)
    SELECT w.ChangedBy, w.ChangedByName, w.Via, N'SourceCredential', COALESCE(i.CredentialId, d.CredentialId),
           LEFT(COALESCE(i.Purpose, d.Purpose) + N': ' + COALESCE(i.Scope, d.Scope), 200),
           CASE WHEN d.CredentialId IS NULL THEN N'insert' WHEN i.CredentialId IS NULL THEN N'delete' ELSE N'update' END,
           CASE WHEN d.CredentialId IS NOT NULL THEN (SELECT d.Purpose, d.Provider, d.ApiUrl, d.Host, d.Scope, d.Model, d.Note, d.Enabled,
                d.ExpiresOn, d.TokenSetAt, d.LlmOrder, d.LlmMaxTokens, d.LlmParallel, d.FeedUser, d.NuGetSources FOR JSON PATH, WITHOUT_ARRAY_WRAPPER, INCLUDE_NULL_VALUES) END,
           CASE WHEN i.CredentialId IS NOT NULL THEN (SELECT i.Purpose, i.Provider, i.ApiUrl, i.Host, i.Scope, i.Model, i.Note, i.Enabled,
                i.ExpiresOn, i.TokenSetAt, i.LlmOrder, i.LlmMaxTokens, i.LlmParallel, i.FeedUser, i.NuGetSources FOR JSON PATH, WITHOUT_ARRAY_WRAPPER, INCLUDE_NULL_VALUES) END
    FROM inserted i FULL OUTER JOIN deleted d ON d.CredentialId = i.CredentialId
    CROSS JOIN [${schema}].fnAuditWho() w
    WHERE d.CredentialId IS NULL OR i.CredentialId IS NULL
       OR EXISTS (SELECT i.Purpose, i.Provider, i.ApiUrl, i.Host, i.Scope, i.Model, i.Note, i.Enabled, i.ExpiresOn, i.TokenSetAt, i.KeyId,
                         i.LlmOrder, i.LlmMaxTokens, i.LlmParallel, i.FeedUser, i.NuGetSources
                  EXCEPT SELECT d.Purpose, d.Provider, d.ApiUrl, d.Host, d.Scope, d.Model, d.Note, d.Enabled, d.ExpiresOn, d.TokenSetAt, d.KeyId,
                         d.LlmOrder, d.LlmMaxTokens, d.LlmParallel, d.FeedUser, d.NuGetSources);
END;
GO

-- Lab services turned on or off (and the administrator's note) in the change history.
CREATE OR ALTER TRIGGER [${schema}].trLabServiceAudit ON [${schema}].LabService
AFTER INSERT, UPDATE, DELETE AS
BEGIN
    SET NOCOUNT ON;
    INSERT [${schema}].AuditLog (ChangedBy, ChangedByName, Via, TableName, RowId, RowName, Action, OldValues, NewValues)
    SELECT w.ChangedBy, w.ChangedByName, w.Via, N'LabService', COALESCE(i.LabServiceId, d.LabServiceId),
           COALESCE(i.Title, d.Title),
           CASE WHEN d.LabServiceId IS NULL THEN N'insert' WHEN i.LabServiceId IS NULL THEN N'delete' ELSE N'update' END,
           CASE WHEN d.LabServiceId IS NOT NULL THEN (SELECT d.Enabled, d.Note
                FOR JSON PATH, WITHOUT_ARRAY_WRAPPER, INCLUDE_NULL_VALUES) END,
           CASE WHEN i.LabServiceId IS NOT NULL THEN (SELECT i.Enabled, i.Note
                FOR JSON PATH, WITHOUT_ARRAY_WRAPPER, INCLUDE_NULL_VALUES) END
    FROM inserted i FULL OUTER JOIN deleted d ON d.LabServiceId = i.LabServiceId
    CROSS JOIN [${schema}].fnAuditWho() w
    WHERE d.LabServiceId IS NULL OR i.LabServiceId IS NULL
       OR EXISTS (SELECT i.Enabled, i.Note EXCEPT SELECT d.Enabled, d.Note);
END;
GO

-- Least-privilege roles. Add database users to them (docs/sign-in.md#roles for the web UI roles on top of them):
--   ${schema}_writer: the scanner; inserts results, never touches the people-maintained columns
--   ${schema}_reader: the web UI and report readers; views and lookup tables only
--   ${schema}_admin: the admin pages of the web UI (and people editing with SQL): business units,
--                    products, the application mapping, organization scans and enabling/disabling their
--                    repositories, the rule review; reads the audit log; also a reader
--   The scan worker (`containerizer worker`) uses a ${schema}_writer login too.
IF DATABASE_PRINCIPAL_ID(N'${schema}_writer') IS NULL CREATE ROLE [${schema}_writer];
IF DATABASE_PRINCIPAL_ID(N'${schema}_reader') IS NULL CREATE ROLE [${schema}_reader];
IF DATABASE_PRINCIPAL_ID(N'${schema}_admin') IS NULL CREATE ROLE [${schema}_admin];
GO
GRANT SELECT ON [${schema}].Rating TO [${schema}_writer];
GRANT SELECT, INSERT ON [${schema}].ApplicationAssessment TO [${schema}_writer];
GRANT SELECT, INSERT ON [${schema}].ComponentAssessment TO [${schema}_writer];
GRANT SELECT, INSERT ON [${schema}].Finding TO [${schema}_writer];
GRANT SELECT, INSERT ON [${schema}].ComponentMigration TO [${schema}_writer];
GRANT SELECT, INSERT ON [${schema}].Application TO [${schema}_writer];
GRANT UPDATE ON [${schema}].Application (Name, RepositoryUrl, SourcePath, LastSeenAt) TO [${schema}_writer];
GRANT SELECT, INSERT ON [${schema}].Component TO [${schema}_writer];
GRANT UPDATE ON [${schema}].Component (Name, LastSeenAt) TO [${schema}_writer];
GRANT SELECT ON [${schema}].SchemaVersion TO [${schema}_writer];
GRANT SELECT ON [${schema}].OrgScan TO [${schema}_writer];
GRANT UPDATE ON [${schema}].OrgScan (NextRunAt) TO [${schema}_writer];
GRANT SELECT ON [${schema}].OrgScanRun TO [${schema}_writer];
GRANT UPDATE ON [${schema}].OrgScanRun (Status, Worker, StartedAt, HeartbeatAt, FinishedAt, ImageTag, ReposListed, ReposTotal,
    ReposDone, ReposNew, ReposDeployed, ReposSkipped, ReposErrors, CurrentRepo, Message, Activity) TO [${schema}_writer];
GRANT SELECT, INSERT ON [${schema}].OrgRepository TO [${schema}_writer];
GRANT UPDATE ON [${schema}].OrgRepository (ProjectName, Name, ExternalId, CloneUrl, WebUrl, RepositoryUrl, DefaultBranch, AppName,
    LastActivityAt, LastSeenAt, RemovedAt, SkipStatus, SkipReason, LastStatus, LastReason, LastCommit, LastCommitAt,
    LastRating, LastScannedAt, LastRunId, LastSeconds, LastDetail) TO [${schema}_writer];
GRANT EXECUTE ON [${schema}].QueueOrgScanRun TO [${schema}_writer];
GRANT SELECT, INSERT ON [${schema}].OrgProject TO [${schema}_writer];
GRANT UPDATE ON [${schema}].OrgProject (LastSeenAt, RemovedAt) TO [${schema}_writer];
GRANT SELECT ON [${schema}].vOrgRepository TO [${schema}_writer];
GRANT SELECT, INSERT ON [${schema}].SandboxCheck TO [${schema}_writer];
GRANT SELECT, INSERT ON [${schema}].SandboxIdpClient TO [${schema}_writer];
GRANT EXECUTE ON [${schema}].ProposeRuleCandidate TO [${schema}_writer];

GRANT SELECT ON [${schema}].vApplicationLatest TO [${schema}_reader];
GRANT SELECT ON [${schema}].vComponentLatest TO [${schema}_reader];
GRANT SELECT ON [${schema}].vFindingLatest TO [${schema}_reader];
GRANT SELECT ON [${schema}].vComponentMigrationLatest TO [${schema}_reader];
GRANT SELECT ON [${schema}].vUnmapped TO [${schema}_reader];
GRANT SELECT ON [${schema}].vAssessmentHistory TO [${schema}_reader];
GRANT SELECT ON [${schema}].vSandboxLatest TO [${schema}_reader];
GRANT SELECT ON [${schema}].vSandboxIdpLatest TO [${schema}_reader];
GRANT SELECT ON [${schema}].Rating TO [${schema}_reader];
GRANT SELECT ON [${schema}].BusinessUnit TO [${schema}_reader];
GRANT SELECT ON [${schema}].Product TO [${schema}_reader];
GRANT SELECT ON [${schema}].ApplicationAssessment (AssessmentId, ApplicationId, AssessedAt, Rating, Score, Confidence, Verified) TO [${schema}_reader];

GRANT SELECT, INSERT, UPDATE, DELETE ON [${schema}].BusinessUnit TO [${schema}_admin];
GRANT SELECT, INSERT, UPDATE, DELETE ON [${schema}].Product TO [${schema}_admin];
GRANT SELECT ON [${schema}].Application TO [${schema}_admin];
GRANT UPDATE ON [${schema}].Application (ProductId, DisplayName, Description, Owner, Retired, SandboxEnabled) TO [${schema}_admin];
GO
-- 36: the application's own output repository; changing it resets the move (the runner moves the files again)
GRANT UPDATE ON [${schema}].Application (OutputRepo, OutputBranch, OutputPath, OutputMovedAt, OutputMovedCommit,
    OutputNamespace, OutputMoveError) TO [${schema}_admin];
GRANT UPDATE ON [${schema}].Application (OutputMovedAt, OutputMovedCommit, OutputNamespace, OutputMoveError)
    TO [${schema}_writer];
-- 37: tags (administrators and operators; the checks are in admin_tags.py)
GRANT UPDATE ON [${schema}].Application (Tags) TO [${schema}_admin];
-- 48: the deploy mode (administrators; admin.set_deploy_mode)
GRANT UPDATE ON [${schema}].Application (DeployMode) TO [${schema}_admin];
-- 49: debug mode in the sandbox (administrators; admin.set_sandbox_debug)
GRANT UPDATE ON [${schema}].Application (SandboxDebug) TO [${schema}_admin];
GRANT SELECT ON [${schema}].AuditLog TO [${schema}_admin];
GRANT SELECT, INSERT ON [${schema}].AccessLog TO [${schema}_admin];
GRANT SELECT, INSERT, UPDATE, DELETE ON [${schema}].DevDatabase TO [${schema}_admin];
GRANT SELECT ON [${schema}].DevDatabase TO [${schema}_writer];
GRANT SELECT, INSERT, UPDATE, DELETE ON [${schema}].OrgScan TO [${schema}_admin];
GRANT SELECT ON [${schema}].OrgScanRun TO [${schema}_admin];
GRANT SELECT ON [${schema}].OrgRepository TO [${schema}_admin];
GRANT UPDATE ON [${schema}].OrgRepository (AdminState, AdminNote, SplitPath) TO [${schema}_admin];
GRANT SELECT ON [${schema}].OrgProject TO [${schema}_admin];
GRANT UPDATE ON [${schema}].OrgProject (AdminState, AdminNote) TO [${schema}_admin];
GRANT SELECT ON [${schema}].vOrgRepository TO [${schema}_admin];
GRANT EXECUTE ON [${schema}].QueueOrgScanRun TO [${schema}_admin];
GRANT EXECUTE ON [${schema}].CancelOrgScanRun TO [${schema}_admin];
GRANT SELECT ON [${schema}].RuleCandidate TO [${schema}_admin];
GRANT UPDATE ON [${schema}].RuleCandidate (Status, ReviewedBy, ReviewedByName, ReviewedAt, ReviewNote, FinalYaml, AppliedAs,
                                           PullRequestUrl, ClaimedBy, ClaimedAt) TO [${schema}_admin];
GRANT SELECT ON [${schema}].RuleEvidence TO [${schema}_admin];
-- source control tokens: the admin pages add, replace and remove them but cannot read the sealed token back;
-- the worker reads them and records their use
GRANT SELECT ON [${schema}].SourceCredential (CredentialId, Purpose, Provider, ApiUrl, Host, Scope, Model, Note, Enabled, ExpiresOn, KeyId,
    TokenSetAt, TokenSetBy, CreatedAt, LastUsedAt, LastResult, LlmOrder, LlmMaxTokens, LlmParallel, FeedUser, NuGetSources) TO [${schema}_admin];
GRANT INSERT, DELETE ON [${schema}].SourceCredential TO [${schema}_admin];
GRANT UPDATE ON [${schema}].SourceCredential (Model, Note, Enabled, ExpiresOn, TokenSealed, KeyId, TokenSetAt, TokenSetBy,
    LlmOrder, LlmMaxTokens, LlmParallel, FeedUser, NuGetSources) TO [${schema}_admin];
GRANT SELECT ON [${schema}].SourceCredential TO [${schema}_writer];
GRANT UPDATE ON [${schema}].SourceCredential (LastUsedAt, LastResult) TO [${schema}_writer];
-- lab services: administrators turn them on or off; the system agent applies it
GRANT SELECT ON [${schema}].LabService TO [${schema}_admin];
GRANT UPDATE ON [${schema}].LabService (Enabled, Note, ChangedAt) TO [${schema}_admin];
IF IS_ROLEMEMBER(N'${schema}_reader', N'${schema}_admin') = 0 ALTER ROLE [${schema}_reader] ADD MEMBER [${schema}_admin];
GO

-- Approving learned rules from the admin pages (rulereview.py, docs/rule-review.md). The internal rules
-- repository is set by administrators on Admin -> Rule review (one row); its token is the write token
-- registered for that repository URL under Source control, which only the scan worker can open. So the
-- web UI does not push: it asks for the approval (Approve* columns), and the worker opens the pull request
-- and records the decision through FinishRuleApproval, in the reviewer's name.
IF OBJECT_ID(N'[${schema}].RulesRepository', N'U') IS NULL
CREATE TABLE [${schema}].RulesRepository (
    RulesRepositoryId int NOT NULL CONSTRAINT PK_RulesRepository PRIMARY KEY CONSTRAINT CK_RulesRepository_One CHECK (RulesRepositoryId = 1),
    RepoUrl       nvarchar(400) NOT NULL CONSTRAINT CK_RulesRepository_Url CHECK (RepoUrl LIKE N'https://_%' AND RepoUrl NOT LIKE N'%[<>"'' ]%'),
    Provider      nvarchar(20)  NOT NULL CONSTRAINT CK_RulesRepository_Provider CHECK (Provider IN (N'azure-devops', N'github', N'gitlab')),
    ApiUrl        nvarchar(400) NULL CONSTRAINT CK_RulesRepository_ApiUrl CHECK (ApiUrl LIKE N'https://_%' AND ApiUrl NOT LIKE N'%[<>"'' ]%'),
    Branch        nvarchar(200) NOT NULL CONSTRAINT DF_RulesRepository_Branch DEFAULT N'main',
    Path          nvarchar(200) NOT NULL CONSTRAINT DF_RulesRepository_Path DEFAULT N'rules',
    ChangedAt     datetime2(0)  NOT NULL CONSTRAINT DF_RulesRepository_ChangedAt DEFAULT SYSUTCDATETIME()
);
GO
CREATE OR ALTER TRIGGER [${schema}].trRulesRepositoryAudit ON [${schema}].RulesRepository
AFTER INSERT, UPDATE, DELETE AS
BEGIN
    SET NOCOUNT ON;
    INSERT [${schema}].AuditLog (ChangedBy, ChangedByName, Via, TableName, RowId, RowName, Action, OldValues, NewValues)
    SELECT w.ChangedBy, w.ChangedByName, w.Via, N'RulesRepository', COALESCE(i.RulesRepositoryId, d.RulesRepositoryId),
           LEFT(COALESCE(i.RepoUrl, d.RepoUrl), 200),
           CASE WHEN d.RulesRepositoryId IS NULL THEN N'insert' WHEN i.RulesRepositoryId IS NULL THEN N'delete' ELSE N'update' END,
           CASE WHEN d.RulesRepositoryId IS NOT NULL THEN (SELECT d.RepoUrl, d.Provider, d.ApiUrl, d.Branch, d.Path
                FOR JSON PATH, WITHOUT_ARRAY_WRAPPER, INCLUDE_NULL_VALUES) END,
           CASE WHEN i.RulesRepositoryId IS NOT NULL THEN (SELECT i.RepoUrl, i.Provider, i.ApiUrl, i.Branch, i.Path
                FOR JSON PATH, WITHOUT_ARRAY_WRAPPER, INCLUDE_NULL_VALUES) END
    FROM inserted i FULL OUTER JOIN deleted d ON d.RulesRepositoryId = i.RulesRepositoryId
    CROSS JOIN [${schema}].fnAuditWho() w
    WHERE d.RulesRepositoryId IS NULL OR i.RulesRepositoryId IS NULL
       OR EXISTS (SELECT i.RepoUrl, i.Provider, i.ApiUrl, i.Branch, i.Path EXCEPT SELECT d.RepoUrl, d.Provider, d.ApiUrl, d.Branch, d.Path);
END;
GO
IF COL_LENGTH(N'[${schema}].RuleCandidate', N'ApproveRequestedAt') IS NULL
ALTER TABLE [${schema}].RuleCandidate ADD
    ApproveRequestedAt datetime2(0)   NULL,         -- a reviewer approved it; the worker opens the pull request
    ApproveBy          nvarchar(256)  NULL,
    ApproveByName      nvarchar(256)  NULL,
    ApproveRole        nvarchar(40)   NULL,
    ApproveYaml        nvarchar(max)  NULL,         -- the rule as the reviewer approved it (with their edits)
    ApproveNote        nvarchar(1000) NULL,
    ApproveStartedAt   datetime2(0)   NULL,         -- the worker took it (taken again after 15 minutes)
    ApplyError         nvarchar(1000) NULL;         -- why the last approval did not go through
GO

-- The worker takes the oldest approval waiting for it (one worker at a time per candidate).
CREATE OR ALTER PROCEDURE [${schema}].NextRuleApproval
AS
BEGIN
    SET NOCOUNT ON;
    SET XACT_ABORT ON;
    DECLARE @id int;
    BEGIN TRANSACTION;
    SELECT TOP (1) @id = CandidateId FROM [${schema}].RuleCandidate WITH (UPDLOCK, READPAST, ROWLOCK)
    WHERE Status = N'pending' AND ApproveRequestedAt IS NOT NULL
      AND (ApproveStartedAt IS NULL OR ApproveStartedAt < DATEADD(minute, -15, SYSUTCDATETIME()))
    ORDER BY ApproveRequestedAt;
    IF @id IS NOT NULL
        UPDATE [${schema}].RuleCandidate SET ApproveStartedAt = SYSUTCDATETIME() WHERE CandidateId = @id;
    COMMIT TRANSACTION;
    SELECT CandidateId, Kind, RuleId, Title, TargetFile, RuleYaml, Confidence, Model, LearnedFrom, SeenCount,
           ApproveBy, ApproveByName, ApproveRole, ApproveYaml, ApproveNote
    FROM [${schema}].RuleCandidate WHERE CandidateId = @id;
END;
GO

-- The worker's result: approved (the pull request is open) in the reviewer's name, or the request is
-- dropped with the reason and the candidate waits again.
CREATE OR ALTER PROCEDURE [${schema}].FinishRuleApproval
    @CandidateId int, @FinalYaml nvarchar(max), @PullRequestUrl nvarchar(400), @Error nvarchar(1000)
AS
BEGIN
    SET NOCOUNT ON;
    DECLARE @by nvarchar(256), @name nvarchar(256), @role nvarchar(40);
    SELECT @by = ApproveBy, @name = ApproveByName, @role = ApproveRole FROM [${schema}].RuleCandidate
    WHERE CandidateId = @CandidateId AND Status = N'pending' AND ApproveStartedAt IS NOT NULL;
    IF @by IS NULL
    BEGIN
        SELECT CAST(0 AS int) AS Updated;
        RETURN;
    END
    -- the change history names the reviewer, not the worker's login
    EXEC sp_set_session_context N'containerizer.user', @by;
    EXEC sp_set_session_context N'containerizer.user_name', @name;
    EXEC sp_set_session_context N'containerizer.via', N'rule review';
    EXEC sp_set_session_context N'containerizer.role', @role;
    IF @Error IS NULL
        UPDATE [${schema}].RuleCandidate SET Status = N'approved', ReviewedBy = ApproveBy, ReviewedByName = ApproveByName,
               ReviewedAt = SYSUTCDATETIME(), ReviewNote = ApproveNote, FinalYaml = @FinalYaml, AppliedAs = N'pr',
               PullRequestUrl = @PullRequestUrl, ClaimedBy = NULL, ClaimedAt = NULL, ApproveRequestedAt = NULL,
               ApproveStartedAt = NULL, ApplyError = NULL
        WHERE CandidateId = @CandidateId AND Status = N'pending' AND ApproveStartedAt IS NOT NULL;
    ELSE
        UPDATE [${schema}].RuleCandidate SET ApproveRequestedAt = NULL, ApproveStartedAt = NULL, ApplyError = @Error,
               ClaimedBy = NULL, ClaimedAt = NULL
        WHERE CandidateId = @CandidateId AND Status = N'pending' AND ApproveStartedAt IS NOT NULL;
    DECLARE @n int = @@ROWCOUNT;
    EXEC sp_set_session_context N'containerizer.user', NULL;
    EXEC sp_set_session_context N'containerizer.user_name', NULL;
    EXEC sp_set_session_context N'containerizer.via', NULL;
    EXEC sp_set_session_context N'containerizer.role', NULL;
    SELECT @n AS Updated;
END;
GO
GRANT SELECT, INSERT, UPDATE, DELETE ON [${schema}].RulesRepository TO [${schema}_admin];
GRANT SELECT ON [${schema}].RulesRepository TO [${schema}_writer];
GRANT UPDATE ON [${schema}].RuleCandidate (ApproveRequestedAt, ApproveBy, ApproveByName, ApproveRole, ApproveYaml, ApproveNote,
                                           ApproveStartedAt, ApplyError) TO [${schema}_admin];
GRANT EXECUTE ON [${schema}].NextRuleApproval TO [${schema}_writer];
GRANT EXECUTE ON [${schema}].FinishRuleApproval TO [${schema}_writer];
GO

IF NOT EXISTS (SELECT 1 FROM [${schema}].SchemaVersion WHERE Version = 2) INSERT [${schema}].SchemaVersion (Version) VALUES (2);
IF NOT EXISTS (SELECT 1 FROM [${schema}].SchemaVersion WHERE Version = 3) INSERT [${schema}].SchemaVersion (Version) VALUES (3);
IF NOT EXISTS (SELECT 1 FROM [${schema}].SchemaVersion WHERE Version = 4) INSERT [${schema}].SchemaVersion (Version) VALUES (4);
IF NOT EXISTS (SELECT 1 FROM [${schema}].SchemaVersion WHERE Version = 5) INSERT [${schema}].SchemaVersion (Version) VALUES (5);
IF NOT EXISTS (SELECT 1 FROM [${schema}].SchemaVersion WHERE Version = 6) INSERT [${schema}].SchemaVersion (Version) VALUES (6);
GO
IF NOT EXISTS (SELECT 1 FROM [${schema}].SchemaVersion WHERE Version = 7) INSERT [${schema}].SchemaVersion (Version) VALUES (7);
IF NOT EXISTS (SELECT 1 FROM [${schema}].SchemaVersion WHERE Version = 8) INSERT [${schema}].SchemaVersion (Version) VALUES (8);
GO
-- 9: rule review (RuleCandidate, RuleEvidence)
IF NOT EXISTS (SELECT 1 FROM [${schema}].SchemaVersion WHERE Version = 9) INSERT [${schema}].SchemaVersion (Version) VALUES (9);
GO
-- 10: source control tokens and the LLM (SourceCredential)
IF NOT EXISTS (SELECT 1 FROM [${schema}].SchemaVersion WHERE Version = 10) INSERT [${schema}].SchemaVersion (Version) VALUES (10);
GO
-- 11: SandboxCheck.Url, UrlCheck (Sandbox HTTPS)
IF NOT EXISTS (SELECT 1 FROM [${schema}].SchemaVersion WHERE Version = 11) INSERT [${schema}].SchemaVersion (Version) VALUES (11);
GO
-- 12: lab services (LabService)
IF NOT EXISTS (SELECT 1 FROM [${schema}].SchemaVersion WHERE Version = 12) INSERT [${schema}].SchemaVersion (Version) VALUES (12);
GO
-- 13: sandbox identity provider registrations (SandboxIdpClient, vSandboxIdpLatest)
IF NOT EXISTS (SELECT 1 FROM [${schema}].SchemaVersion WHERE Version = 13) INSERT [${schema}].SchemaVersion (Version) VALUES (13);
-- 14: dev database backups for PostgreSQL and MySQL (CK_DevDatabase_Engine); more lab services
IF NOT EXISTS (SELECT 1 FROM [${schema}].SchemaVersion WHERE Version = 14) INSERT [${schema}].SchemaVersion (Version) VALUES (14);
-- 15: approving learned rules from the admin pages (RulesRepository, RuleCandidate.Approve*)
IF NOT EXISTS (SELECT 1 FROM [${schema}].SchemaVersion WHERE Version = 15) INSERT [${schema}].SchemaVersion (Version) VALUES (15);
GO
-- 16: work estimates removed (EffortDays dropped from the assessment tables and views)
IF NOT EXISTS (SELECT 1 FROM [${schema}].SchemaVersion WHERE Version = 16) INSERT [${schema}].SchemaVersion (Version) VALUES (16);
GO
-- 17: discovery runs and projects of organization scans (OrgScanRun.Kind, OrgProject); disabled repositories
-- and projects left out of the results views
IF NOT EXISTS (SELECT 1 FROM [${schema}].SchemaVersion WHERE Version = 17) INSERT [${schema}].SchemaVersion (Version) VALUES (17);
GO
-- 18: LLM-heavy mode of organization scans (OrgScan.LlmHeavy)
IF NOT EXISTS (SELECT 1 FROM [${schema}].SchemaVersion WHERE Version = 18) INSERT [${schema}].SchemaVersion (Version) VALUES (18);
GO

-- 19: the LLM queue (llmqueue.py, docs/source-control.md#queued-llm-reviews). LLM jobs that do not hold up
-- the scans: the queue runner (`containerizer llm-queue`) asks them when Admin -> LLM queue lets it. Kind is
-- the kind of job ('review': a component review a scan with queued LLM reviews did not ask); Payload is
-- what the kind's handler needs (for a review: the exact prompt, model and answer cache key), Result its
-- answer (JSON) and Summary one line of it. Reason, RuleVerdict and Confidence are the component review's,
-- for the queue page. The order is COALESCE(AdminRank, Priority), highest first: administrators move jobs
-- by setting AdminRank. One job per Kind and DedupeKey waits at a time (QueueLlmJob). EstInputTokens is
-- estimated from the prompt when queued (llmqueue.estimate_tokens); InputTokens, OutputTokens and Seconds
-- are what the answer really took, with the Endpoint that gave it.
IF OBJECT_ID(N'[${schema}].LlmJob', N'U') IS NULL
CREATE TABLE [${schema}].LlmJob (
    JobId          int IDENTITY(1,1) NOT NULL CONSTRAINT PK_LlmJob PRIMARY KEY,
    Kind           nvarchar(20)   NOT NULL CONSTRAINT CK_LlmJob_Kind CHECK (Kind IN (N'review', N'refactor')),
    Reason         nvarchar(40)   NULL,              -- review: uncertain, second-opinion
    Status         nvarchar(20)   NOT NULL CONSTRAINT DF_LlmJob_Status DEFAULT N'queued'
                   CONSTRAINT CK_LlmJob_Status CHECK (Status IN (N'queued', N'running', N'answered', N'failed', N'skipped')),
    Priority       int            NOT NULL,          -- computed by the side that queued it (llmqueue.priority)
    AdminRank      float          NULL,              -- set by people: replaces Priority in the order
    ScanId         int            NULL CONSTRAINT FK_LlmJob_Scan REFERENCES [${schema}].OrgScan (ScanId),
    RepositoryId   int            NULL CONSTRAINT FK_LlmJob_Repository REFERENCES [${schema}].OrgRepository (RepositoryId),
    Repository     nvarchar(400)  NULL,              -- project/repository (organization scans) or the app name
    App            nvarchar(200)  NULL,
    SourceKey      nvarchar(400)  NULL,              -- as Application.SourceKey
    ApplicationId  int            NULL CONSTRAINT FK_LlmJob_Application REFERENCES [${schema}].Application (ApplicationId),
    AssessmentId   int            NULL,              -- the assessment a job is about, when there is one
    Component      nvarchar(200)  NULL,
    ProjectPath    nvarchar(400)  NULL,              -- as Component.ProjectPath
    RuleVerdict    nvarchar(20)   NULL,
    Confidence     decimal(4,2)   NULL,              -- the rules' confidence
    DedupeKey      nvarchar(64)   NOT NULL,          -- review: the answer cache key
    Model          nvarchar(200)  NULL,
    RequestedBy    nvarchar(256)  NULL,              -- "scan <name>", "command line" or the person who ordered it
    Payload        nvarchar(max)  NOT NULL CONSTRAINT CK_LlmJob_Payload CHECK (ISJSON(Payload) = 1),
    Result         nvarchar(max)  NULL CONSTRAINT CK_LlmJob_Result CHECK (Result IS NULL OR ISJSON(Result) = 1),
    Summary        nvarchar(400)  NULL,
    Error          nvarchar(1000) NULL,
    Note           nvarchar(400)  NULL,
    InputChars     int            NULL,              -- characters of everything sent to the LLM (system, prompt, schema)
    EstInputTokens int            NULL,              -- InputChars / 3.5 when queued; the queue page uses the learned ratio
    InputTokens    int            NULL,              -- what the answer took
    OutputTokens   int            NULL,
    Endpoint       nvarchar(400)  NULL,              -- the LLM that answered: backend, server URL, model
    Parallel       tinyint        NULL,              -- jobs the runner was asking at the same time
    Attempts       int            NOT NULL CONSTRAINT DF_LlmJob_Attempts DEFAULT 0,
    NotBefore      datetime2(0)   NULL,              -- a failed attempt is tried again after this
    QueuedAt       datetime2(0)   NOT NULL CONSTRAINT DF_LlmJob_QueuedAt DEFAULT SYSUTCDATETIME(),
    StartedAt      datetime2(0)   NULL,
    HeartbeatAt    datetime2(0)   NULL,
    FinishedAt     datetime2(0)   NULL,
    Runner         nvarchar(256)  NULL,
    Seconds        decimal(9,1)   NULL
);
GO
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'IX_LlmJob_Status' AND object_id = OBJECT_ID(N'[${schema}].LlmJob'))
CREATE INDEX IX_LlmJob_Status ON [${schema}].LlmJob (Status, Kind) INCLUDE (Priority, AdminRank, NotBefore, QueuedAt);
GO
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'IX_LlmJob_Dedupe' AND object_id = OBJECT_ID(N'[${schema}].LlmJob'))
CREATE INDEX IX_LlmJob_Dedupe ON [${schema}].LlmJob (DedupeKey, Kind) INCLUDE (Status, FinishedAt);
GO
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'IX_LlmJob_Source' AND object_id = OBJECT_ID(N'[${schema}].LlmJob'))
CREATE INDEX IX_LlmJob_Source ON [${schema}].LlmJob (SourceKey, ProjectPath) INCLUDE (Kind, Status);
GO

-- What the queue runner learned about each LLM endpoint (backend, server URL and model), for the estimates on
-- the queue page: Kind '*' holds the endpoint's characters per input token and speed (prompt and generated
-- tokens per second when the server reports timings, else tokens per second overall, as observed with
-- Parallel jobs at once), the other rows the output tokens per job kind. Each figure is a moving average
-- that weighs the newest answer by 0.2 (llmqueue.ALPHA). Not audited: statistics only.
IF OBJECT_ID(N'[${schema}].LlmSpeed', N'U') IS NULL
CREATE TABLE [${schema}].LlmSpeed (
    Endpoint              nvarchar(400) NOT NULL,
    Kind                  nvarchar(20)  NOT NULL,
    Model                 nvarchar(200) NULL,
    CharsPerToken         float NULL,
    PromptTokensPerSecond float NULL,
    GenTokensPerSecond    float NULL,
    TokensPerSecond       float NULL,
    OutputTokens          float NULL,
    Parallel              tinyint NULL,
    Samples               int NOT NULL CONSTRAINT DF_LlmSpeed_Samples DEFAULT 0,
    UpdatedAt             datetime2(0) NOT NULL CONSTRAINT DF_LlmSpeed_UpdatedAt DEFAULT SYSUTCDATETIME(),
    CONSTRAINT PK_LlmSpeed PRIMARY KEY (Endpoint, Kind)
);
GO

-- When the queue runner may start jobs (one row, Admin -> LLM queue). WindowDays: Mon=1 ... Sun=64, 0 every
-- day; WindowStart/WindowEnd: minutes after midnight UTC, both NULL for all day; a window ending before it
-- starts wraps midnight. OnlyWhenIdle: no scan running and the 1-minute load per CPU below MaxLoadPerCpu.
IF OBJECT_ID(N'[${schema}].LlmQueueSettings', N'U') IS NULL
CREATE TABLE [${schema}].LlmQueueSettings (
    SettingsId     int NOT NULL CONSTRAINT PK_LlmQueueSettings PRIMARY KEY CONSTRAINT CK_LlmQueueSettings_One CHECK (SettingsId = 1),
    Paused         bit NOT NULL CONSTRAINT DF_LlmQueueSettings_Paused DEFAULT 0,
    WindowDays     tinyint NOT NULL CONSTRAINT DF_LlmQueueSettings_Days DEFAULT 0
                   CONSTRAINT CK_LlmQueueSettings_Days CHECK (WindowDays BETWEEN 0 AND 127),
    WindowStart    smallint NULL CONSTRAINT CK_LlmQueueSettings_Start CHECK (WindowStart BETWEEN 0 AND 1439),
    WindowEnd      smallint NULL CONSTRAINT CK_LlmQueueSettings_End CHECK (WindowEnd BETWEEN 0 AND 1439),
    OnlyWhenIdle   bit NOT NULL CONSTRAINT DF_LlmQueueSettings_Idle DEFAULT 1,
    MaxLoadPerCpu  decimal(4,2) NOT NULL CONSTRAINT DF_LlmQueueSettings_Load DEFAULT 0.5
                   CONSTRAINT CK_LlmQueueSettings_Load CHECK (MaxLoadPerCpu BETWEEN 0 AND 16),
    Parallel       tinyint NOT NULL CONSTRAINT DF_LlmQueueSettings_Parallel DEFAULT 1
                   CONSTRAINT CK_LlmQueueSettings_Parallel CHECK (Parallel BETWEEN 1 AND 16),
    ChangedAt      datetime2(0) NOT NULL CONSTRAINT DF_LlmQueueSettings_ChangedAt DEFAULT SYSUTCDATETIME(),
    CONSTRAINT CK_LlmQueueSettings_Window CHECK ((WindowStart IS NULL AND WindowEnd IS NULL)
                                                 OR (WindowStart IS NOT NULL AND WindowEnd IS NOT NULL))
);
GO
-- the one settings row, seeded before its audit trigger exists: a default is not a change anyone made
IF NOT EXISTS (SELECT 1 FROM [${schema}].LlmQueueSettings) INSERT [${schema}].LlmQueueSettings (SettingsId) VALUES (1);
GO

-- Queue a job, unless one of the same Kind and DedupeKey is already queued or running. Returns the JobId
-- (0: one is waiting). A newer job about the same component replaces a queued older one (its code or the
-- rules changed since): that one is skipped as superseded.
CREATE OR ALTER PROCEDURE [${schema}].QueueLlmJob @Kind nvarchar(20), @Reason nvarchar(40) = NULL, @ScanId int = NULL,
    @ProjectName nvarchar(200) = NULL, @RepoName nvarchar(200) = NULL, @Repository nvarchar(400) = NULL,
    @App nvarchar(200) = NULL, @SourceKey nvarchar(400) = NULL, @ApplicationId int = NULL, @AssessmentId int = NULL,
    @Component nvarchar(200) = NULL, @ProjectPath nvarchar(400) = NULL, @RuleVerdict nvarchar(20) = NULL,
    @Confidence decimal(4,2) = NULL, @Priority int, @DedupeKey nvarchar(64), @Model nvarchar(200) = NULL,
    @RequestedBy nvarchar(256) = NULL, @InputChars int = NULL, @EstInputTokens int = NULL, @Payload nvarchar(max)
AS
BEGIN
    SET NOCOUNT ON; SET XACT_ABORT ON;
    DECLARE @id int = 0;
    BEGIN TRANSACTION;
    IF NOT EXISTS (SELECT 1 FROM [${schema}].LlmJob WITH (UPDLOCK, HOLDLOCK)
                   WHERE Kind = @Kind AND DedupeKey = @DedupeKey AND Status IN (N'queued', N'running'))
    BEGIN
        IF @SourceKey IS NOT NULL AND @ProjectPath IS NOT NULL
            UPDATE [${schema}].LlmJob SET Status = N'skipped', Note = N'superseded by a newer scan', FinishedAt = SYSUTCDATETIME()
            WHERE Status = N'queued' AND Kind = @Kind AND SourceKey = @SourceKey AND ProjectPath = @ProjectPath;
        INSERT [${schema}].LlmJob (Kind, Reason, Priority, ScanId, RepositoryId, Repository, App, SourceKey, ApplicationId,
                                   AssessmentId, Component, ProjectPath, RuleVerdict, Confidence, DedupeKey, Model,
                                   RequestedBy, InputChars, EstInputTokens, Payload)
        SELECT @Kind, @Reason, @Priority, @ScanId,
               (SELECT r.RepositoryId FROM [${schema}].OrgRepository r
                WHERE r.ScanId = @ScanId AND r.ProjectName = @ProjectName AND r.Name = @RepoName),
               @Repository, @App, @SourceKey,
               COALESCE(@ApplicationId, (SELECT a.ApplicationId FROM [${schema}].Application a WHERE a.SourceKey = @SourceKey)),
               @AssessmentId, @Component, @ProjectPath, @RuleVerdict, @Confidence, @DedupeKey, @Model,
               COALESCE(@RequestedBy, w.ChangedBy), @InputChars, @EstInputTokens, @Payload
        FROM [${schema}].fnAuditWho() w;
        SET @id = SCOPE_IDENTITY();
    END
    COMMIT;
    SELECT @id AS JobId;
END;
GO

-- Jobs queued, moved, skipped, queued again, answered or failed (not the runner taking one, nor its heartbeats).
CREATE OR ALTER TRIGGER [${schema}].trLlmJobAudit ON [${schema}].LlmJob
AFTER INSERT, UPDATE, DELETE AS
BEGIN
    SET NOCOUNT ON;
    INSERT [${schema}].AuditLog (ChangedBy, ChangedByName, Via, TableName, RowId, RowName, Action, OldValues, NewValues)
    SELECT w.ChangedBy, w.ChangedByName, w.Via, N'LlmJob', COALESCE(i.JobId, d.JobId),
           LEFT(COALESCE(i.Repository, d.Repository, i.App, d.App, i.Kind, d.Kind)
                + COALESCE(N' / ' + COALESCE(i.Component, d.Component), N''), 200),
           CASE WHEN d.JobId IS NULL THEN N'insert' WHEN i.JobId IS NULL THEN N'delete' ELSE N'update' END,
           CASE WHEN d.JobId IS NOT NULL THEN (SELECT d.Kind, d.Reason, d.Status, d.Priority, d.AdminRank, d.Summary, d.Error,
                d.RequestedBy FOR JSON PATH, WITHOUT_ARRAY_WRAPPER, INCLUDE_NULL_VALUES) END,
           CASE WHEN i.JobId IS NOT NULL THEN (SELECT i.Kind, i.Reason, i.Status, i.Priority, i.AdminRank, i.Summary, i.Error,
                i.RequestedBy FOR JSON PATH, WITHOUT_ARRAY_WRAPPER, INCLUDE_NULL_VALUES) END
    FROM inserted i FULL OUTER JOIN deleted d ON d.JobId = i.JobId
    CROSS JOIN [${schema}].fnAuditWho() w
    WHERE d.JobId IS NULL OR i.JobId IS NULL
       OR (i.Status <> N'running' AND EXISTS (SELECT i.Status, i.AdminRank EXCEPT SELECT d.Status, d.AdminRank));
END;
GO

CREATE OR ALTER TRIGGER [${schema}].trLlmQueueSettingsAudit ON [${schema}].LlmQueueSettings
AFTER INSERT, UPDATE, DELETE AS
BEGIN
    SET NOCOUNT ON;
    INSERT [${schema}].AuditLog (ChangedBy, ChangedByName, Via, TableName, RowId, RowName, Action, OldValues, NewValues)
    SELECT w.ChangedBy, w.ChangedByName, w.Via, N'LlmQueueSettings', COALESCE(i.SettingsId, d.SettingsId), N'LLM queue',
           CASE WHEN d.SettingsId IS NULL THEN N'insert' WHEN i.SettingsId IS NULL THEN N'delete' ELSE N'update' END,
           CASE WHEN d.SettingsId IS NOT NULL THEN (SELECT d.Paused, d.WindowDays, d.WindowStart, d.WindowEnd, d.OnlyWhenIdle,
                d.MaxLoadPerCpu, d.Parallel FOR JSON PATH, WITHOUT_ARRAY_WRAPPER, INCLUDE_NULL_VALUES) END,
           CASE WHEN i.SettingsId IS NOT NULL THEN (SELECT i.Paused, i.WindowDays, i.WindowStart, i.WindowEnd, i.OnlyWhenIdle,
                i.MaxLoadPerCpu, i.Parallel FOR JSON PATH, WITHOUT_ARRAY_WRAPPER, INCLUDE_NULL_VALUES) END
    FROM inserted i FULL OUTER JOIN deleted d ON d.SettingsId = i.SettingsId
    CROSS JOIN [${schema}].fnAuditWho() w
    WHERE d.SettingsId IS NULL OR i.SettingsId IS NULL
       OR EXISTS (SELECT i.Paused, i.WindowDays, i.WindowStart, i.WindowEnd, i.OnlyWhenIdle, i.MaxLoadPerCpu, i.Parallel
                  EXCEPT SELECT d.Paused, d.WindowDays, d.WindowStart, d.WindowEnd, d.OnlyWhenIdle, d.MaxLoadPerCpu, d.Parallel);
END;
GO

-- The latest component review of every component (not the superseded or skipped ones), for the results pages.
CREATE OR ALTER VIEW [${schema}].vLlmReviewLatest AS
SELECT x.ApplicationId, c.ComponentId, x.JobId, x.Reason, x.Status, x.QueuedAt, x.FinishedAt, x.Model,
       r.verdict AS Verdict, TRY_CAST(r.confidence AS decimal(4,2)) AS LlmConfidence, r.reasoning AS Reasoning
FROM (SELECT j.JobId, j.Reason, j.Status, j.QueuedAt, j.FinishedAt, j.Model, j.Result, j.ProjectPath, a.ApplicationId,
             ROW_NUMBER() OVER (PARTITION BY j.SourceKey, j.ProjectPath ORDER BY j.JobId DESC) AS N
      FROM [${schema}].LlmJob j
      JOIN [${schema}].Application a ON a.SourceKey = j.SourceKey
      WHERE j.Kind = N'review' AND j.Status <> N'skipped') x
JOIN [${schema}].Component c ON c.ApplicationId = x.ApplicationId AND c.ProjectPath = x.ProjectPath
OUTER APPLY OPENJSON(x.Result) WITH (verdict nvarchar(20), confidence float, reasoning nvarchar(max)) r
WHERE x.N = 1;
GO

GRANT SELECT ON [${schema}].LlmJob TO [${schema}_writer];
GRANT UPDATE ON [${schema}].LlmJob (Status, Runner, StartedAt, HeartbeatAt, FinishedAt, Attempts, NotBefore, Result, Summary,
    Error, Note, Seconds, InputTokens, OutputTokens, Endpoint, Parallel) TO [${schema}_writer];
GRANT SELECT, INSERT, UPDATE ON [${schema}].LlmSpeed TO [${schema}_writer];
GRANT SELECT ON [${schema}].LlmSpeed TO [${schema}_admin];
GRANT EXECUTE ON [${schema}].QueueLlmJob TO [${schema}_writer];
GRANT SELECT ON [${schema}].LlmQueueSettings TO [${schema}_writer];
GRANT SELECT ON [${schema}].LlmJob TO [${schema}_admin];
GRANT UPDATE ON [${schema}].LlmJob (AdminRank, Status, Attempts, NotBefore, Error, Note, FinishedAt) TO [${schema}_admin];
GRANT EXECUTE ON [${schema}].QueueLlmJob TO [${schema}_admin];
GRANT SELECT, UPDATE ON [${schema}].LlmQueueSettings TO [${schema}_admin];
GRANT SELECT ON [${schema}].vLlmReviewLatest TO [${schema}_reader];
GO
-- 19: the LLM queue (LlmJob, LlmSpeed, LlmQueueSettings, vLlmReviewLatest) and queued LLM reviews of organization scans
-- (OrgScan.LlmMode)
IF NOT EXISTS (SELECT 1 FROM [${schema}].SchemaVersion WHERE Version = 19) INSERT [${schema}].SchemaVersion (Version) VALUES (19);
GO

-- 20: refactoring patches (refactor.py, docs/refactoring.md). An operator or administrator orders the code
-- changes of a B-rated application (or one component); the order is an LlmJob of Kind 'refactor' whose
-- Payload lists the findings to fix, the assessed commit and where the source is (the scan worker's clone),
-- and whose Result holds the patch (a `git format-patch`), its status (verified, applies-only, failed), what
-- became of each finding and the log tail of the build and run. While it runs, Summary says how far it is
-- (generating, verifying). The kind is added to CK_LlmJob_Kind of databases from schema 19.
IF EXISTS (SELECT 1 FROM sys.check_constraints WHERE name = N'CK_LlmJob_Kind'
           AND parent_object_id = OBJECT_ID(N'[${schema}].LlmJob') AND definition NOT LIKE N'%refactor%')
    ALTER TABLE [${schema}].LlmJob DROP CONSTRAINT CK_LlmJob_Kind;
GO
IF NOT EXISTS (SELECT 1 FROM sys.check_constraints WHERE name = N'CK_LlmJob_Kind'
               AND parent_object_id = OBJECT_ID(N'[${schema}].LlmJob'))
    ALTER TABLE [${schema}].LlmJob ADD CONSTRAINT CK_LlmJob_Kind CHECK (Kind IN (N'review', N'refactor'));
GO

-- The refactoring orders of every application with their status, for the results pages (no patch, no
-- payload, nobody's name: the patches are on the admin pages, for operators and administrators).
-- Status: queued, generating, verifying, verified, applies-only, failed, cancelled (refactor.order_status).
CREATE OR ALTER VIEW [${schema}].vRefactorOrder AS
SELECT j.JobId, COALESCE(j.ApplicationId, a.ApplicationId) AS ApplicationId, j.AssessmentId, j.Component, j.ProjectPath,
       CASE WHEN j.Status = N'queued' THEN N'queued'
            WHEN j.Status = N'running' THEN CASE WHEN j.Summary LIKE N'verifying%' THEN N'verifying' ELSE N'generating' END
            WHEN j.Status = N'answered' AND JSON_VALUE(j.Result, '$$.status') IN (N'verified', N'applies-only', N'failed')
                 THEN JSON_VALUE(j.Result, '$$.status')
            WHEN j.Status = N'skipped' THEN N'cancelled'
            ELSE N'failed' END AS Status,
       j.Summary, JSON_VALUE(j.Payload, '$$.commit') AS SourceCommit, j.QueuedAt, j.StartedAt, j.FinishedAt
FROM [${schema}].LlmJob j
LEFT JOIN [${schema}].Application a ON a.SourceKey = j.SourceKey
WHERE j.Kind = N'refactor';
GO
GRANT SELECT ON [${schema}].vRefactorOrder TO [${schema}_reader];
-- what an order is made from: the latest assessment's report (the findings with their evidence) and its commit
GRANT SELECT ON [${schema}].ApplicationAssessment (ReportJson, SourceCommit, SourceBranch) TO [${schema}_admin];
GO
-- 20: refactoring patches (LlmJob Kind 'refactor', vRefactorOrder)
IF NOT EXISTS (SELECT 1 FROM [${schema}].SchemaVersion WHERE Version = 20) INSERT [${schema}].SchemaVersion (Version) VALUES (20);
GO

-- API keys for the JSON API (admin_apikeys.py): the key itself is shown once and never stored, only its
-- SHA-256. Revoked or expired keys are refused. The change history records creating and revoking a key,
-- not every use (LastUsedAt).
IF OBJECT_ID(N'[${schema}].ApiKey', N'U') IS NULL
CREATE TABLE [${schema}].ApiKey (
    ApiKeyId    int IDENTITY(1,1) NOT NULL CONSTRAINT PK_ApiKey PRIMARY KEY,
    Name        nvarchar(100)  NOT NULL,
    Prefix      char(8)        NOT NULL CONSTRAINT UQ_ApiKey_Prefix UNIQUE,
    KeyHash     binary(32)     NOT NULL,
    Role        nvarchar(10)   NOT NULL CONSTRAINT CK_ApiKey_Role CHECK (Role IN (N'read', N'full')),
    CreatedBy   nvarchar(256)  NOT NULL,
    CreatedAt   datetime2(0)   NOT NULL CONSTRAINT DF_ApiKey_CreatedAt DEFAULT SYSUTCDATETIME(),
    ExpiresAt   datetime2(0)   NULL,
    LastUsedAt  datetime2(0)   NULL,
    RevokedAt   datetime2(0)   NULL,
    RevokedBy   nvarchar(256)  NULL
);
GO
CREATE OR ALTER TRIGGER [${schema}].trApiKeyAudit ON [${schema}].ApiKey
AFTER INSERT, UPDATE, DELETE AS
BEGIN
    SET NOCOUNT ON;
    INSERT [${schema}].AuditLog (ChangedBy, ChangedByName, Via, TableName, RowId, RowName, Action, OldValues, NewValues)
    SELECT w.ChangedBy, w.ChangedByName, w.Via, N'ApiKey', COALESCE(i.ApiKeyId, d.ApiKeyId), COALESCE(i.Name, d.Name),
           CASE WHEN d.ApiKeyId IS NULL THEN N'insert' WHEN i.ApiKeyId IS NULL THEN N'delete' ELSE N'update' END,
           CASE WHEN d.ApiKeyId IS NOT NULL THEN (SELECT d.Name, d.Prefix, d.Role, d.ExpiresAt, d.RevokedAt, d.RevokedBy
                FOR JSON PATH, WITHOUT_ARRAY_WRAPPER, INCLUDE_NULL_VALUES) END,
           CASE WHEN i.ApiKeyId IS NOT NULL THEN (SELECT i.Name, i.Prefix, i.Role, i.ExpiresAt, i.RevokedAt, i.RevokedBy
                FOR JSON PATH, WITHOUT_ARRAY_WRAPPER, INCLUDE_NULL_VALUES) END
    FROM inserted i FULL OUTER JOIN deleted d ON d.ApiKeyId = i.ApiKeyId
    CROSS JOIN [${schema}].fnAuditWho() w
    WHERE d.ApiKeyId IS NULL OR i.ApiKeyId IS NULL
       OR EXISTS (SELECT i.Name, i.Role, i.ExpiresAt, i.RevokedAt EXCEPT SELECT d.Name, d.Role, d.ExpiresAt, d.RevokedAt);
END;
GO
GRANT SELECT, INSERT ON [${schema}].ApiKey TO [${schema}_admin];
GRANT UPDATE ON [${schema}].ApiKey (LastUsedAt, RevokedAt, RevokedBy) TO [${schema}_admin];
GO
-- 21: API keys
IF NOT EXISTS (SELECT 1 FROM [${schema}].SchemaVersion WHERE Version = 21) INSERT [${schema}].SchemaVersion (Version) VALUES (21);
GO

-- 22: approval of LLM jobs, on for every job by default (an administrator gives the LLM more room as the
-- results earn trust). An administrator decides which jobs wait for approval before the runner takes
-- them (ApproveKinds: 'refactor', 'review' or both; ApproveMinTokens: only jobs estimated to read at least
-- this many tokens, 0: all of those kinds). Such a job is queued with Status 'approval'; approving it makes
-- it 'queued' (ApprovedBy, ApprovedAt), rejecting it 'skipped'.
IF COL_LENGTH(N'[${schema}].LlmQueueSettings', N'ApproveKinds') IS NULL
    ALTER TABLE [${schema}].LlmQueueSettings ADD ApproveKinds nvarchar(40) NULL
        CONSTRAINT DF_LlmQueueSettings_ApproveKinds DEFAULT N'egress,link,refactor,review' WITH VALUES,
        ApproveMinTokens int NOT NULL CONSTRAINT DF_LlmQueueSettings_ApproveMin DEFAULT 0
        CONSTRAINT CK_LlmQueueSettings_ApproveMin CHECK (ApproveMinTokens BETWEEN 0 AND 10000000);
GO
IF COL_LENGTH(N'[${schema}].LlmJob', N'ApprovedBy') IS NULL
    ALTER TABLE [${schema}].LlmJob ADD ApprovedBy nvarchar(256) NULL, ApprovedAt datetime2(0) NULL;
GO
IF EXISTS (SELECT 1 FROM sys.check_constraints WHERE name = N'CK_LlmJob_Status'
           AND parent_object_id = OBJECT_ID(N'[${schema}].LlmJob') AND definition NOT LIKE N'%approval%')
    ALTER TABLE [${schema}].LlmJob DROP CONSTRAINT CK_LlmJob_Status;
GO
IF NOT EXISTS (SELECT 1 FROM sys.check_constraints WHERE name = N'CK_LlmJob_Status'
               AND parent_object_id = OBJECT_ID(N'[${schema}].LlmJob'))
    ALTER TABLE [${schema}].LlmJob ADD CONSTRAINT CK_LlmJob_Status
        CHECK (Status IN (N'approval', N'queued', N'running', N'answered', N'failed', N'skipped'));
GO
-- 29: automatic approval also by the length of the queue: a job of a kind that needs approval and is estimated under
-- ApproveMinTokens starts by itself only while fewer than ApproveMaxQueued jobs are queued or running (0: any length);
-- AutoApproveLlmJobs approves the waiting ones as the queue gets shorter. Every kind can need approval (link and
-- egress reviews could not before).
IF COL_LENGTH(N'[${schema}].LlmQueueSettings', N'ApproveMaxQueued') IS NULL
    ALTER TABLE [${schema}].LlmQueueSettings ADD ApproveMaxQueued int NOT NULL
        CONSTRAINT DF_LlmQueueSettings_ApproveMaxQueued DEFAULT 0
        CONSTRAINT CK_LlmQueueSettings_ApproveMaxQueued CHECK (ApproveMaxQueued BETWEEN 0 AND 100000);
GO
-- 29: jobs that wait too long are rejected automatically: waiting for approval or queued for more than
-- RejectAfterHours (0: never), counted from the approval when there was one (AutoRejectLlmJobs)
IF COL_LENGTH(N'[${schema}].LlmQueueSettings', N'RejectAfterHours') IS NULL
    ALTER TABLE [${schema}].LlmQueueSettings ADD RejectAfterHours int NOT NULL
        CONSTRAINT DF_LlmQueueSettings_RejectAfterHours DEFAULT 0
        CONSTRAINT CK_LlmQueueSettings_RejectAfterHours CHECK (RejectAfterHours BETWEEN 0 AND 8760);
GO
-- 30: the appliance's built-in LLM beside the registered LLMs in the LLM queue: its place in their order (LocalOrder;
-- NULL: only when no LLM is registered, as before) and the biggest job it takes (LocalMaxTokens; 0: any)
IF COL_LENGTH(N'[${schema}].LlmQueueSettings', N'LocalOrder') IS NULL
    ALTER TABLE [${schema}].LlmQueueSettings ADD LocalOrder int NULL
        CONSTRAINT CK_LlmQueueSettings_LocalOrder CHECK (LocalOrder BETWEEN 0 AND 1000);
GO
IF COL_LENGTH(N'[${schema}].LlmQueueSettings', N'LocalMaxTokens') IS NULL
    ALTER TABLE [${schema}].LlmQueueSettings ADD LocalMaxTokens int NOT NULL
        CONSTRAINT DF_LlmQueueSettings_LocalMaxTokens DEFAULT 0
        CONSTRAINT CK_LlmQueueSettings_LocalMaxTokens CHECK (LocalMaxTokens BETWEEN 0 AND 10000000);
GO
-- 31: LLM-heavy windows (llmqueue.py, docs/source-control.md#llm-heavy-for-a-while). An administrator turns LLM-heavy
-- mode on for one application, or one of its components (ProjectPath; NULL: the whole application), for some hours
-- (Admin -> Applications). Until EndsAt its LLM jobs need no approval and go before every other job in the queue
-- (fnLlmJobHeavy), scans with queued LLM reviews queue a review of each of its components, and scans run LLM-heavy
-- mode for it where the appliance allows that (CZ_LLM_HEAVY). Ending it early sets EndsAt (EndedBy, EndedAt).
IF OBJECT_ID(N'[${schema}].LlmHeavyWindow', N'U') IS NULL
CREATE TABLE [${schema}].LlmHeavyWindow (
    WindowId       int IDENTITY(1,1) NOT NULL CONSTRAINT PK_LlmHeavyWindow PRIMARY KEY,
    ApplicationId  int            NOT NULL CONSTRAINT FK_LlmHeavyWindow_Application
                                  REFERENCES [${schema}].Application (ApplicationId),
    ProjectPath    nvarchar(400)  NULL,              -- one component (Component.ProjectPath); NULL: the whole application
    Component      nvarchar(200)  NULL,              -- its name when it was turned on
    StartsAt       datetime2(0)   NOT NULL CONSTRAINT DF_LlmHeavyWindow_StartsAt DEFAULT SYSUTCDATETIME(),
    EndsAt         datetime2(0)   NOT NULL,
    Hours          int            NOT NULL CONSTRAINT CK_LlmHeavyWindow_Hours CHECK (Hours BETWEEN 1 AND 168),
    CreatedBy      nvarchar(256)  NULL,
    CreatedByName  nvarchar(256)  NULL,
    EndedBy        nvarchar(256)  NULL,              -- ended before its time
    EndedByName    nvarchar(256)  NULL,
    EndedAt        datetime2(0)   NULL
);
GO
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'IX_LlmHeavyWindow_Ends'
               AND object_id = OBJECT_ID(N'[${schema}].LlmHeavyWindow'))
CREATE INDEX IX_LlmHeavyWindow_Ends ON [${schema}].LlmHeavyWindow (EndsAt) INCLUDE (ApplicationId, ProjectPath, StartsAt);
GO
CREATE OR ALTER VIEW [${schema}].vLlmHeavyActive AS
SELECT w.WindowId, w.ApplicationId, a.SourceKey, COALESCE(a.DisplayName, a.Name) AS ApplicationName, w.ProjectPath,
       w.Component, w.StartsAt, w.EndsAt, w.Hours, w.CreatedBy, w.CreatedByName
FROM [${schema}].LlmHeavyWindow w JOIN [${schema}].Application a ON a.ApplicationId = w.ApplicationId
WHERE w.EndsAt > SYSUTCDATETIME();          -- a window starts when it is turned on (StartsAt rounds to the second)
GO
-- the LLM-heavy window a job falls in (the one that lasts longest), if any: its application (by id or SourceKey) and,
-- for a window of one component, that component's ProjectPath
CREATE OR ALTER FUNCTION [${schema}].fnLlmJobHeavy (@ApplicationId int, @SourceKey nvarchar(400), @ProjectPath nvarchar(400))
RETURNS TABLE AS RETURN (
    SELECT TOP (1) h.WindowId, h.EndsAt FROM [${schema}].vLlmHeavyActive h
    WHERE (h.ApplicationId = @ApplicationId OR h.SourceKey = @SourceKey)
      AND (h.ProjectPath IS NULL OR h.ProjectPath = @ProjectPath)
    ORDER BY h.EndsAt DESC
);
GO
CREATE OR ALTER TRIGGER [${schema}].trLlmHeavyWindowAudit ON [${schema}].LlmHeavyWindow
AFTER INSERT, UPDATE AS
BEGIN
    SET NOCOUNT ON;
    INSERT [${schema}].AuditLog (ChangedBy, ChangedByName, Via, TableName, RowId, RowName, Action, OldValues, NewValues)
    SELECT w.ChangedBy, w.ChangedByName, w.Via, N'LlmHeavyWindow', i.WindowId,
           LEFT(N'LLM-heavy: ' + COALESCE(i.Component, N'the whole application') + N' of application '
                + CAST(i.ApplicationId AS nvarchar(10)), 200),
           CASE WHEN d.WindowId IS NULL THEN N'insert' ELSE N'update' END,
           CASE WHEN d.WindowId IS NOT NULL THEN (SELECT d.EndsAt, d.EndedBy FOR JSON PATH, WITHOUT_ARRAY_WRAPPER, INCLUDE_NULL_VALUES) END,
           (SELECT i.ApplicationId, i.ProjectPath, i.StartsAt, i.EndsAt, i.Hours, i.EndedBy
            FOR JSON PATH, WITHOUT_ARRAY_WRAPPER, INCLUDE_NULL_VALUES)
    FROM inserted i LEFT JOIN deleted d ON d.WindowId = i.WindowId
    CROSS JOIN [${schema}].fnAuditWho() w;
END;
GO
GRANT SELECT ON [${schema}].vLlmHeavyActive TO [${schema}_writer];
GRANT SELECT ON [${schema}].fnLlmJobHeavy TO [${schema}_writer];
GRANT SELECT ON [${schema}].vLlmHeavyActive TO [${schema}_admin];
GRANT SELECT ON [${schema}].fnLlmJobHeavy TO [${schema}_admin];
GRANT SELECT, INSERT ON [${schema}].LlmHeavyWindow TO [${schema}_admin];
GRANT UPDATE ON [${schema}].LlmHeavyWindow (EndsAt, EndedBy, EndedByName, EndedAt) TO [${schema}_admin];
-- the form's components (Admin -> Applications)
GRANT SELECT ON [${schema}].Component (ComponentId, ApplicationId, ProjectPath, Name) TO [${schema}_admin];
GO
CREATE OR ALTER PROCEDURE [${schema}].QueueLlmJob @Kind nvarchar(20), @Reason nvarchar(40) = NULL, @ScanId int = NULL,
    @ProjectName nvarchar(200) = NULL, @RepoName nvarchar(200) = NULL, @Repository nvarchar(400) = NULL,
    @App nvarchar(200) = NULL, @SourceKey nvarchar(400) = NULL, @ApplicationId int = NULL, @AssessmentId int = NULL,
    @Component nvarchar(200) = NULL, @ProjectPath nvarchar(400) = NULL, @RuleVerdict nvarchar(20) = NULL,
    @Confidence decimal(4,2) = NULL, @Priority int, @DedupeKey nvarchar(64), @Model nvarchar(200) = NULL,
    @RequestedBy nvarchar(256) = NULL, @InputChars int = NULL, @EstInputTokens int = NULL, @Payload nvarchar(max)
AS
BEGIN
    SET NOCOUNT ON; SET XACT_ABORT ON;
    DECLARE @id int = 0, @status nvarchar(20) = N'queued';
    -- the approval policy (LlmQueueSettings): this kind, and at least that many estimated input tokens
    IF EXISTS (SELECT 1 FROM [${schema}].LlmQueueSettings s
               WHERE s.ApproveKinds IS NOT NULL
                 AND CHARINDEX(N',' + @Kind + N',', N',' + REPLACE(s.ApproveKinds, N' ', N'') + N',') > 0
                 AND (COALESCE(@EstInputTokens, 0) >= s.ApproveMinTokens
                      OR (s.ApproveMaxQueued > 0
                          AND (SELECT COUNT(*) FROM [${schema}].LlmJob q WHERE q.Status IN (N'queued', N'running'))
                              >= s.ApproveMaxQueued)))
        SET @status = N'approval';
    -- an LLM-heavy window of its application or component (31): no approval
    DECLARE @heavy datetime2(0) = (SELECT h.EndsAt FROM [${schema}].fnLlmJobHeavy(
        COALESCE(@ApplicationId, (SELECT a.ApplicationId FROM [${schema}].Application a WHERE a.SourceKey = @SourceKey)),
        @SourceKey, @ProjectPath) h);
    IF @heavy IS NOT NULL SET @status = N'queued';
    BEGIN TRANSACTION;
    IF NOT EXISTS (SELECT 1 FROM [${schema}].LlmJob WITH (UPDLOCK, HOLDLOCK)
                   WHERE Kind = @Kind AND DedupeKey = @DedupeKey AND Status IN (N'approval', N'queued', N'running'))
    BEGIN
        IF @SourceKey IS NOT NULL AND @ProjectPath IS NOT NULL
            UPDATE [${schema}].LlmJob SET Status = N'skipped', Note = N'superseded by a newer scan', FinishedAt = SYSUTCDATETIME()
            WHERE Status IN (N'approval', N'queued') AND Kind = @Kind AND SourceKey = @SourceKey AND ProjectPath = @ProjectPath;
        INSERT [${schema}].LlmJob (Kind, Reason, Priority, ScanId, RepositoryId, Repository, App, SourceKey, ApplicationId,
                                   AssessmentId, Component, ProjectPath, RuleVerdict, Confidence, DedupeKey, Model,
                                   RequestedBy, InputChars, EstInputTokens, Payload, Status, ApprovedBy, ApprovedAt)
        SELECT @Kind, @Reason, @Priority, @ScanId,
               (SELECT r.RepositoryId FROM [${schema}].OrgRepository r
                WHERE r.ScanId = @ScanId AND r.ProjectName = @ProjectName AND r.Name = @RepoName),
               @Repository, @App, @SourceKey,
               COALESCE(@ApplicationId, (SELECT a.ApplicationId FROM [${schema}].Application a WHERE a.SourceKey = @SourceKey)),
               @AssessmentId, @Component, @ProjectPath, @RuleVerdict, @Confidence, @DedupeKey, @Model,
               COALESCE(@RequestedBy, w.ChangedBy), @InputChars, @EstInputTokens, @Payload, @status,
               CASE WHEN @heavy IS NOT NULL THEN N'automatic: LLM-heavy until ' + FORMAT(@heavy, N'yyyy-MM-dd HH:mm') + N' UTC' END,
               CASE WHEN @heavy IS NOT NULL THEN SYSUTCDATETIME() END
        FROM [${schema}].fnAuditWho() w;
        SET @id = SCOPE_IDENTITY();
    END
    COMMIT;
    SELECT @id AS JobId;
END;
GO
CREATE OR ALTER TRIGGER [${schema}].trLlmQueueSettingsAudit ON [${schema}].LlmQueueSettings
AFTER INSERT, UPDATE, DELETE AS
BEGIN
    SET NOCOUNT ON;
    INSERT [${schema}].AuditLog (ChangedBy, ChangedByName, Via, TableName, RowId, RowName, Action, OldValues, NewValues)
    SELECT w.ChangedBy, w.ChangedByName, w.Via, N'LlmQueueSettings', COALESCE(i.SettingsId, d.SettingsId), N'LLM queue',
           CASE WHEN d.SettingsId IS NULL THEN N'insert' WHEN i.SettingsId IS NULL THEN N'delete' ELSE N'update' END,
           CASE WHEN d.SettingsId IS NOT NULL THEN (SELECT d.Paused, d.WindowDays, d.WindowStart, d.WindowEnd, d.OnlyWhenIdle,
                d.MaxLoadPerCpu, d.Parallel, d.ApproveKinds, d.ApproveMinTokens, d.ApproveMaxQueued, d.RejectAfterHours,
                d.LocalOrder, d.LocalMaxTokens FOR JSON PATH, WITHOUT_ARRAY_WRAPPER, INCLUDE_NULL_VALUES) END,
           CASE WHEN i.SettingsId IS NOT NULL THEN (SELECT i.Paused, i.WindowDays, i.WindowStart, i.WindowEnd, i.OnlyWhenIdle,
                i.MaxLoadPerCpu, i.Parallel, i.ApproveKinds, i.ApproveMinTokens, i.ApproveMaxQueued, i.RejectAfterHours,
                i.LocalOrder, i.LocalMaxTokens FOR JSON PATH, WITHOUT_ARRAY_WRAPPER, INCLUDE_NULL_VALUES) END
    FROM inserted i FULL OUTER JOIN deleted d ON d.SettingsId = i.SettingsId
    CROSS JOIN [${schema}].fnAuditWho() w
    WHERE d.SettingsId IS NULL OR i.SettingsId IS NULL
       OR EXISTS (SELECT i.Paused, i.WindowDays, i.WindowStart, i.WindowEnd, i.OnlyWhenIdle, i.MaxLoadPerCpu, i.Parallel,
                         i.ApproveKinds, i.ApproveMinTokens, i.ApproveMaxQueued, i.RejectAfterHours, i.LocalOrder, i.LocalMaxTokens
                  EXCEPT SELECT d.Paused, d.WindowDays, d.WindowStart, d.WindowEnd, d.OnlyWhenIdle, d.MaxLoadPerCpu, d.Parallel,
                         d.ApproveKinds, d.ApproveMinTokens, d.ApproveMaxQueued, d.RejectAfterHours, d.LocalOrder, d.LocalMaxTokens);
END;
GO
-- 29: every kind of job can wait for approval; settings still at the old default (refactoring orders and component
-- reviews) get the kinds added since then, so that "by default every job waits" holds for link and egress reviews too
IF NOT EXISTS (SELECT 1 FROM [${schema}].SchemaVersion WHERE Version = 29)
    UPDATE [${schema}].LlmQueueSettings SET ApproveKinds = N'egress,link,refactor,review'
    WHERE ApproveKinds = N'refactor,review';
GO
-- Approve by the rules (LlmQueueSettings): jobs of a kind that needs no approval (any longer), and jobs estimated under
-- ApproveMinTokens while the queue has room (fewer than ApproveMaxQueued queued or running; 0: no limit), highest
-- priority first. The queue runner calls it before it takes jobs, the admin pages after a change. Returns how many.
CREATE OR ALTER PROCEDURE [${schema}].AutoApproveLlmJobs
AS
BEGIN
    SET NOCOUNT ON; SET XACT_ABORT ON;
    DECLARE @kinds nvarchar(200), @min int, @maxq int, @n int = 0, @free int;
    SELECT @kinds = N',' + REPLACE(COALESCE(ApproveKinds, N''), N' ', N'') + N',', @min = ApproveMinTokens,
           @maxq = ApproveMaxQueued
    FROM [${schema}].LlmQueueSettings WHERE SettingsId = 1;
    BEGIN TRANSACTION;
    IF @kinds IS NOT NULL
    BEGIN
        UPDATE [${schema}].LlmJob WITH (UPDLOCK, HOLDLOCK)
        SET Status = N'queued', ApprovedBy = N'automatic: its kind needs no approval', ApprovedAt = SYSUTCDATETIME()
        WHERE Status = N'approval' AND CHARINDEX(N',' + Kind + N',', @kinds) = 0;
        SET @n = @@ROWCOUNT;
    END;
    IF @kinds IS NOT NULL AND @min > 0
    BEGIN
        SET @free = CASE WHEN @maxq > 0
                         THEN @maxq - (SELECT COUNT(*) FROM [${schema}].LlmJob WITH (UPDLOCK, HOLDLOCK)
                                       WHERE Status IN (N'queued', N'running'))
                         ELSE 2147483647 END;
        IF @free > 0
        BEGIN
            WITH c AS (SELECT TOP (@free) Status, ApprovedBy, ApprovedAt FROM [${schema}].LlmJob WITH (UPDLOCK, HOLDLOCK)
                       WHERE Status = N'approval' AND COALESCE(EstInputTokens, 0) < @min
                       ORDER BY COALESCE(AdminRank, CAST(Priority AS float)) DESC, JobId)
            UPDATE c SET Status = N'queued', ApprovedAt = SYSUTCDATETIME(),
                         ApprovedBy = N'automatic: estimated under ' + FORMAT(@min, N'N0') + N' tokens'
                                      + CASE WHEN @maxq > 0 THEN N' and the queue had room' ELSE N'' END;
            SET @n += @@ROWCOUNT;
        END;
    END;
    -- jobs of an application or component in an LLM-heavy window (31)
    UPDATE j SET Status = N'queued', ApprovedAt = SYSUTCDATETIME(),
                 ApprovedBy = N'automatic: LLM-heavy until ' + FORMAT(h.EndsAt, N'yyyy-MM-dd HH:mm') + N' UTC'
    FROM [${schema}].LlmJob j WITH (UPDLOCK, HOLDLOCK)
    CROSS APPLY [${schema}].fnLlmJobHeavy(j.ApplicationId, j.SourceKey, j.ProjectPath) h
    WHERE j.Status = N'approval';
    SET @n += @@ROWCOUNT;
    COMMIT;
    SELECT @n AS Approved;
END;
GO
GRANT EXECUTE ON [${schema}].AutoApproveLlmJobs TO [${schema}_writer];
GRANT EXECUTE ON [${schema}].AutoApproveLlmJobs TO [${schema}_admin];
GO
-- Reject what waited too long (LlmQueueSettings.RejectAfterHours): waiting for approval or queued (never running)
-- for longer than that since it was queued (again), or approved, whichever was later. Called with AutoApproveLlmJobs, before it. Returns how many.
CREATE OR ALTER PROCEDURE [${schema}].AutoRejectLlmJobs
AS
BEGIN
    SET NOCOUNT ON;
    DECLARE @hours int = (SELECT RejectAfterHours FROM [${schema}].LlmQueueSettings WHERE SettingsId = 1), @n int = 0;
    IF COALESCE(@hours, 0) > 0
    BEGIN
        -- from the later of the approval and the (last) queueing: Requeue and a job back in the queue (a runner
        -- restarted) start the wait again; before, an approved job requeued was rejected again at once
        UPDATE [${schema}].LlmJob
        SET Status = N'skipped', FinishedAt = SYSUTCDATETIME(),
            Note = N'rejected automatically: waited more than ' + CAST(@hours AS nvarchar(10))
                   + CASE WHEN @hours = 1 THEN N' hour' ELSE N' hours' END
        WHERE Status IN (N'approval', N'queued')
          AND CASE WHEN ApprovedAt > QueuedAt THEN ApprovedAt ELSE QueuedAt END < DATEADD(hour, -@hours, SYSUTCDATETIME());
        SET @n = @@ROWCOUNT;
    END;
    SELECT @n AS Rejected;
END;
GO
GRANT EXECUTE ON [${schema}].AutoRejectLlmJobs TO [${schema}_writer];
GRANT EXECUTE ON [${schema}].AutoRejectLlmJobs TO [${schema}_admin];
-- requeueing a job starts its wait again (RejectAfterHours counts from QueuedAt)
GRANT UPDATE ON [${schema}].LlmJob (QueuedAt) TO [${schema}_admin];
GO
-- ... and so does a job the runner puts back in the queue (stopped, restarted for an app update, or found without a
-- runner): llmqueue.Runner.release and recover
GRANT UPDATE ON [${schema}].LlmJob (QueuedAt) TO [${schema}_writer];
GO
GRANT UPDATE ON [${schema}].LlmJob (ApprovedBy, ApprovedAt) TO [${schema}_admin];
GO
-- orders waiting for approval show as such on the results pages
CREATE OR ALTER VIEW [${schema}].vRefactorOrder AS
SELECT j.JobId, COALESCE(j.ApplicationId, a.ApplicationId) AS ApplicationId, j.AssessmentId, j.Component, j.ProjectPath,
       CASE WHEN j.Status = N'approval' THEN N'approval'
            WHEN j.Status = N'queued' THEN N'queued'
            WHEN j.Status = N'running' THEN CASE WHEN j.Summary LIKE N'verifying%' THEN N'verifying' ELSE N'generating' END
            WHEN j.Status = N'answered' AND JSON_VALUE(j.Result, '$$.status') IN (N'verified', N'applies-only', N'failed')
                 THEN JSON_VALUE(j.Result, '$$.status')
            WHEN j.Status = N'skipped' THEN N'cancelled'
            ELSE N'failed' END AS Status,
       j.Summary, JSON_VALUE(j.Payload, '$$.commit') AS SourceCommit, j.QueuedAt, j.StartedAt, j.FinishedAt,
       JSON_VALUE(j.Result, '$$.verification[0].status') AS VerifyStatus,
       j.InputChars, j.EstInputTokens, j.InputTokens, j.OutputTokens, j.Seconds,
       COALESCE(JSON_VALUE(j.Payload, '$$.goal'), N'fix') AS Goal
FROM [${schema}].LlmJob j
LEFT JOIN [${schema}].Application a ON a.SourceKey = j.SourceKey
WHERE j.Kind = N'refactor';
GO
-- the learned LLM speed (tokens per second, no content): the results pages estimate how long orders take
GRANT SELECT ON [${schema}].LlmSpeed TO [${schema}_reader];
GO
IF NOT EXISTS (SELECT 1 FROM [${schema}].SchemaVersion WHERE Version = 22) INSERT [${schema}].SchemaVersion (Version) VALUES (22);
GO

-- 23: "Make it A" (refactoring goal rating-a, refactor.py) and its sandbox variant (variant.py). The variant's
-- deployment and health are in the order's Result (sandbox): not in SandboxCheck, so the original
-- application's sandbox results stay as they are. "Remove from the sandbox" records the request
-- (RemoveRequestedAt/By, admin login); the queue runner (writer login), which holds the output repository's
-- write token, removes the variant and records it in Result. The view gains the order's goal, the rating of
-- the patched copy, the variant's state and URL, and the status 'deploying'.
IF COL_LENGTH(N'[${schema}].LlmJob', N'RemoveRequestedAt') IS NULL
    ALTER TABLE [${schema}].LlmJob ADD RemoveRequestedAt datetime2(0) NULL, RemoveRequestedBy nvarchar(256) NULL;
GO
GRANT UPDATE ON [${schema}].LlmJob (RemoveRequestedAt, RemoveRequestedBy) TO [${schema}_admin];
GO
-- Try again on an application whose sandbox runs an order's patched copy (scanagain.py, 0.16.4): the request
-- (RedeployRequestedAt/By, admin login); the queue runner builds the same patch again (variant.redeploy_requested)
-- and records it in Result (sandbox.redeploy_of).
IF COL_LENGTH(N'[${schema}].LlmJob', N'RedeployRequestedAt') IS NULL
    ALTER TABLE [${schema}].LlmJob ADD RedeployRequestedAt datetime2(0) NULL, RedeployRequestedBy nvarchar(256) NULL;
GO
GRANT UPDATE ON [${schema}].LlmJob (RedeployRequestedAt, RedeployRequestedBy) TO [${schema}_admin];
GO
-- 33: Cancel on a job being asked (Admin -> LLM queue): an administrator asks (CancelRequestedAt/By, admin login); the
-- queue runner that holds the job sees it at its next heartbeat, stops the job's LLM calls and records it as skipped,
-- "cancelled by ..." (writer login: Status, Note)
IF COL_LENGTH(N'[${schema}].LlmJob', N'CancelRequestedAt') IS NULL
    ALTER TABLE [${schema}].LlmJob ADD CancelRequestedAt datetime2(0) NULL, CancelRequestedBy nvarchar(256) NULL;
GO
GRANT UPDATE ON [${schema}].LlmJob (CancelRequestedAt, CancelRequestedBy) TO [${schema}_admin];
GO
CREATE OR ALTER VIEW [${schema}].vRefactorOrder AS
SELECT j.JobId, COALESCE(j.ApplicationId, a.ApplicationId) AS ApplicationId, j.AssessmentId, j.Component, j.ProjectPath,
       CASE WHEN j.Status = N'approval' THEN N'approval'
            WHEN j.Status = N'queued' THEN N'queued'
            WHEN j.Status = N'running' THEN CASE WHEN j.Summary LIKE N'verifying%' THEN N'verifying'
                                                 WHEN j.Summary LIKE N'deploying%' THEN N'deploying'
                                                 ELSE N'generating' END
            WHEN j.Status = N'answered' AND JSON_VALUE(j.Result, '$$.status') IN (N'verified', N'applies-only', N'failed')
                 THEN JSON_VALUE(j.Result, '$$.status')
            WHEN j.Status = N'skipped' THEN N'cancelled'
            ELSE N'failed' END AS Status,
       j.Summary, JSON_VALUE(j.Payload, '$$.commit') AS SourceCommit, j.QueuedAt, j.StartedAt, j.FinishedAt,
       JSON_VALUE(j.Result, '$$.verification[0].status') AS VerifyStatus,
       j.InputChars, j.EstInputTokens, j.InputTokens, j.OutputTokens, j.Seconds,
       COALESCE(JSON_VALUE(j.Payload, '$$.goal'), N'fix') AS Goal,
       JSON_VALUE(j.Result, '$$.rating_after') AS RatingAfter,
       CASE WHEN j.Status = N'running' AND j.Summary LIKE N'deploying%' THEN N'deploying'
            ELSE JSON_VALUE(j.Result, '$$.sandbox.status') END AS SandboxStatus,
       JSON_VALUE(j.Result, '$$.sandbox.url') AS SandboxUrl
FROM [${schema}].LlmJob j
LEFT JOIN [${schema}].Application a ON a.SourceKey = j.SourceKey
WHERE j.Kind = N'refactor';
GO
IF NOT EXISTS (SELECT 1 FROM [${schema}].SchemaVersion WHERE Version = 23) INSERT [${schema}].SchemaVersion (Version) VALUES (23);
GO

-- 24: egress (egress.py, docs/egress.md). The egress observer (`containerizer egress-observe`, a writer login on
-- the sandbox node) records the connections the sandbox's NetworkPolicies dropped, per namespace, component,
-- destination (the FQDN a pod of the namespace looked up just before, else the IP), port and protocol
-- (RecordEgressFlow adds to the counts). The LLM queue runner's egress review (LlmJob Kind 'egress') turns the
-- new ones into decisions: proposed, reported, suspicious (EgressDecision); administrators, operators and the
-- application's product owners approve or reject a proposal (admin login: Status, DecidedBy/At); the runner
-- writes connectivity.yaml and the NetworkPolicy to the output repository and records the commit.
IF OBJECT_ID(N'[${schema}].EgressFlow', N'U') IS NULL
CREATE TABLE [${schema}].EgressFlow (
    FlowId        bigint IDENTITY(1,1) NOT NULL CONSTRAINT PK_EgressFlow PRIMARY KEY,
    Namespace     nvarchar(63)   NOT NULL,
    Component     nvarchar(63)   NOT NULL,            -- the pod's app.kubernetes.io/name ('' when it has none)
    Destination   nvarchar(253)  NOT NULL,            -- FQDN, or the IP address when no name is known
    Named         bit            NOT NULL,
    DestinationIp nvarchar(45)   NULL,                -- the last address seen
    Port          int            NOT NULL,            -- 0: no port (ICMP)
    Protocol      nvarchar(10)   NOT NULL,
    Packets       int            NOT NULL,            -- dropped packets logged (kube-router logs at most 10 a minute per policy)
    FirstSeen     datetime2(0)   NOT NULL,
    LastSeen      datetime2(0)   NOT NULL,
    Pods          nvarchar(2000) NULL,                -- JSON: a few pods [{"pod", "ip"}]
    Policy        nvarchar(253)  NULL,                -- the NetworkPolicy that dropped it
    Observer      nvarchar(256)  NULL,
    CONSTRAINT UQ_EgressFlow UNIQUE (Namespace, Component, Destination, Port, Protocol)
);
GO
-- which layer blocked it, the last time: network-policy (kube-router's NFLOG), appliance-firewall (the appliance's
-- egress allow-list, kernel log cz-egress-drop), dns-filter (the appliance's DNS filter refused the name; Port 0)
IF COL_LENGTH(N'[${schema}].EgressFlow', N'Layer') IS NULL
    ALTER TABLE [${schema}].EgressFlow ADD Layer nvarchar(20) NULL;
GO
CREATE OR ALTER PROCEDURE [${schema}].RecordEgressFlow @Namespace nvarchar(63), @Component nvarchar(63),
    @Destination nvarchar(253), @Named bit, @DestinationIp nvarchar(45) = NULL, @Port int, @Protocol nvarchar(10),
    @Packets int, @FirstSeen datetime2(0), @LastSeen datetime2(0), @Pods nvarchar(2000) = NULL,
    @Policy nvarchar(253) = NULL, @Observer nvarchar(256) = NULL, @Layer nvarchar(20) = NULL
AS
BEGIN
    SET NOCOUNT ON; SET XACT_ABORT ON;
    BEGIN TRANSACTION;
    UPDATE [${schema}].EgressFlow WITH (UPDLOCK, HOLDLOCK)
    SET Packets = CASE WHEN Packets > 2000000000 - @Packets THEN 2000000000 ELSE Packets + @Packets END,
        LastSeen = CASE WHEN @LastSeen > LastSeen THEN @LastSeen ELSE LastSeen END,
        FirstSeen = CASE WHEN @FirstSeen < FirstSeen THEN @FirstSeen ELSE FirstSeen END,
        DestinationIp = COALESCE(@DestinationIp, DestinationIp), Pods = COALESCE(@Pods, Pods),
        Policy = COALESCE(@Policy, Policy), Observer = COALESCE(@Observer, Observer), Layer = COALESCE(@Layer, Layer)
    WHERE Namespace = @Namespace AND Component = @Component AND Destination = @Destination AND Port = @Port
      AND Protocol = @Protocol;
    IF @@ROWCOUNT = 0
        INSERT [${schema}].EgressFlow (Namespace, Component, Destination, Named, DestinationIp, Port, Protocol, Packets,
                                       FirstSeen, LastSeen, Pods, Policy, Observer, Layer)
        VALUES (@Namespace, @Component, @Destination, @Named, @DestinationIp, @Port, @Protocol, @Packets, @FirstSeen,
                @LastSeen, @Pods, @Policy, @Observer, @Layer);
    COMMIT;
END;
GO
IF OBJECT_ID(N'[${schema}].EgressDecision', N'U') IS NULL
CREATE TABLE [${schema}].EgressDecision (
    DecisionId     int IDENTITY(1,1) NOT NULL CONSTRAINT PK_EgressDecision PRIMARY KEY,
    ApplicationId  int            NOT NULL CONSTRAINT FK_EgressDecision_Application REFERENCES [${schema}].Application (ApplicationId),
    Namespace      nvarchar(63)   NOT NULL,           -- where it was observed (a sandbox variant's namespace too)
    Component      nvarchar(63)   NOT NULL,
    Destination    nvarchar(253)  NOT NULL,
    Port           int            NOT NULL,
    Protocol       nvarchar(10)   NOT NULL,
    -- what the review said: propose (the configuration or code names it), report (nothing names it), suspicious,
    -- platform (a platform namespace), unnamed (an IP address without a name), in-cluster (a pod or service address)
    Verdict        nvarchar(20)   NOT NULL CONSTRAINT CK_EgressDecision_Verdict
                   CHECK (Verdict IN (N'propose', N'report', N'suspicious', N'platform', N'unnamed', N'in-cluster')),
    Status         nvarchar(20)   NOT NULL CONSTRAINT CK_EgressDecision_Status
                   CHECK (Status IN (N'proposed', N'reported', N'suspicious', N'approved', N'rejected')),
    Category       nvarchar(40)   NULL,               -- why the pre-filter decided (paste-site, metadata, ip-literal, ...)
    Reason         nvarchar(1000) NULL,
    Evidence       nvarchar(max)  NULL,               -- JSON: [{"file", "line", "quote", "verified"}]
    Flows          nvarchar(max)  NULL,               -- JSON: the flows when it was reviewed (packets, first/last seen, pods)
    JobId          int            NULL,               -- the egress review (LlmJob) that decided
    CreatedAt      datetime2(0)   NOT NULL CONSTRAINT DF_EgressDecision_CreatedAt DEFAULT SYSUTCDATETIME(),
    DecidedBy      nvarchar(256)  NULL,
    DecidedByName  nvarchar(256)  NULL,
    DecidedAt      datetime2(0)   NULL,
    CommittedAt    datetime2(0)   NULL,               -- written to the output repository (connectivity.yaml)
    CommitRevision nvarchar(64)   NULL,
    CommitError    nvarchar(600)  NULL,
    CONSTRAINT UQ_EgressDecision UNIQUE (ApplicationId, Component, Destination, Port, Protocol)
);
GO
CREATE OR ALTER TRIGGER [${schema}].trEgressDecisionAudit ON [${schema}].EgressDecision
AFTER UPDATE AS
BEGIN
    SET NOCOUNT ON;
    INSERT [${schema}].AuditLog (ChangedBy, ChangedByName, Via, TableName, RowId, RowName, Action, OldValues, NewValues)
    SELECT w.ChangedBy, w.ChangedByName, w.Via, N'EgressDecision', i.DecisionId,
           LEFT(i.Destination + N':' + CAST(i.Port AS nvarchar(5)) + N'/' + i.Protocol, 200), N'update',
           (SELECT d.Status, d.DecidedBy, d.DecidedAt FOR JSON PATH, WITHOUT_ARRAY_WRAPPER, INCLUDE_NULL_VALUES),
           (SELECT i.Status, i.DecidedBy, i.DecidedAt FOR JSON PATH, WITHOUT_ARRAY_WRAPPER, INCLUDE_NULL_VALUES)
    FROM inserted i JOIN deleted d ON d.DecisionId = i.DecisionId
    CROSS JOIN [${schema}].fnAuditWho() w
    WHERE i.Status <> d.Status;
END;
GO
IF EXISTS (SELECT 1 FROM sys.check_constraints WHERE name = N'CK_LlmJob_Kind'
           AND parent_object_id = OBJECT_ID(N'[${schema}].LlmJob') AND definition NOT LIKE N'%egress%')
    ALTER TABLE [${schema}].LlmJob DROP CONSTRAINT CK_LlmJob_Kind;
GO
IF NOT EXISTS (SELECT 1 FROM sys.check_constraints WHERE name = N'CK_LlmJob_Kind'
               AND parent_object_id = OBJECT_ID(N'[${schema}].LlmJob'))
    ALTER TABLE [${schema}].LlmJob ADD CONSTRAINT CK_LlmJob_Kind CHECK (Kind IN (N'review', N'refactor', N'egress'));
GO
-- Which application a sandbox namespace runs: the latest sandbox check of the namespace (sandbox verify), and the
-- "Make it A" variants that are in the sandbox (their order's application).
CREATE OR ALTER VIEW [${schema}].vSandboxNamespace AS
SELECT x.Namespace, x.ApplicationId, x.Variant, x.CheckedAt, x.Status
FROM (SELECT s.Namespace, s.ApplicationId, CAST(0 AS bit) AS Variant, s.CheckedAt, s.Status,
             ROW_NUMBER() OVER (PARTITION BY s.Namespace ORDER BY s.CheckedAt DESC, s.CheckId DESC) AS n
      FROM [${schema}].SandboxCheck s
      UNION ALL
      SELECT CAST(JSON_VALUE(j.Result, '$$.sandbox.namespace') AS nvarchar(63)), COALESCE(j.ApplicationId, a.ApplicationId),
             CAST(1 AS bit), j.FinishedAt,
             CASE WHEN JSON_VALUE(j.Result, '$$.sandbox.status') = N'running' THEN N'healthy'
                  ELSE CAST(JSON_VALUE(j.Result, '$$.sandbox.status') AS nvarchar(20)) END, 1
      FROM [${schema}].LlmJob j LEFT JOIN [${schema}].Application a ON a.SourceKey = j.SourceKey
      WHERE j.Kind = N'refactor' AND j.Status = N'answered' AND JSON_VALUE(j.Result, '$$.sandbox.namespace') IS NOT NULL
        AND JSON_VALUE(j.Result, '$$.sandbox.removed_at') IS NULL) x
WHERE x.n = 1 AND x.ApplicationId IS NOT NULL;
GO
CREATE OR ALTER VIEW [${schema}].vEgressFlow AS
SELECT f.FlowId, n.ApplicationId, n.Variant, f.Namespace, f.Component, f.Destination, f.Named, f.DestinationIp, f.Port,
       f.Protocol, f.Packets, f.FirstSeen, f.LastSeen, f.Pods, f.Policy, f.Layer
FROM [${schema}].EgressFlow f
LEFT JOIN [${schema}].vSandboxNamespace n ON n.Namespace = f.Namespace;
GO
CREATE OR ALTER VIEW [${schema}].vEgressDecision AS
SELECT d.DecisionId, d.ApplicationId, d.Namespace, d.Component, d.Destination, d.Port, d.Protocol, d.Verdict, d.Status,
       d.Category, d.Reason, d.Evidence, d.Flows, d.JobId, d.CreatedAt, d.DecidedBy, d.DecidedByName, d.DecidedAt,
       d.CommittedAt, d.CommitRevision, d.CommitError
FROM [${schema}].EgressDecision d
JOIN [${schema}].Application a ON a.ApplicationId = d.ApplicationId
WHERE a.Retired = 0;
GO
-- What the latest assessment of each application inferred about its network (assessment.json "network": the
-- service ports, configured destinations with their file and line, the dependencies the NetworkPolicy opens)
CREATE OR ALTER VIEW [${schema}].vNetworkLatest AS
SELECT aa.ApplicationId, aa.AssessmentId, aa.AssessedAt, JSON_QUERY(aa.ReportJson, '$$.network') AS NetworkJson
FROM [${schema}].ApplicationAssessment aa
WHERE aa.AssessmentId = (SELECT MAX(x.AssessmentId) FROM [${schema}].ApplicationAssessment x WHERE x.ApplicationId = aa.ApplicationId);
GO
GRANT SELECT ON [${schema}].EgressFlow TO [${schema}_writer];
GRANT EXECUTE ON [${schema}].RecordEgressFlow TO [${schema}_writer];
GRANT SELECT, INSERT ON [${schema}].EgressDecision TO [${schema}_writer];
GRANT UPDATE ON [${schema}].EgressDecision (CommittedAt, CommitRevision, CommitError) TO [${schema}_writer];
GRANT SELECT ON [${schema}].vSandboxNamespace TO [${schema}_writer];
GRANT SELECT ON [${schema}].vEgressFlow TO [${schema}_writer];
GRANT SELECT ON [${schema}].vEgressDecision TO [${schema}_writer];
GRANT SELECT ON [${schema}].vNetworkLatest TO [${schema}_writer];
GRANT SELECT ON [${schema}].vApplicationLatest TO [${schema}_writer];
GRANT SELECT ON [${schema}].vSandboxLatest TO [${schema}_writer];
GRANT SELECT ON [${schema}].vEgressFlow TO [${schema}_reader];
GRANT SELECT ON [${schema}].vEgressDecision TO [${schema}_reader];
GRANT SELECT ON [${schema}].vNetworkLatest TO [${schema}_reader];
GRANT SELECT ON [${schema}].vEgressDecision TO [${schema}_admin];
GRANT SELECT ON [${schema}].vEgressFlow TO [${schema}_admin];
GRANT SELECT ON [${schema}].vNetworkLatest TO [${schema}_admin];
GRANT SELECT ON [${schema}].EgressDecision (DecisionId, ApplicationId, Verdict, Status, Destination) TO [${schema}_admin];
GRANT UPDATE ON [${schema}].EgressDecision (Status, DecidedBy, DecidedByName, DecidedAt, CommittedAt) TO [${schema}_admin];
GO
IF NOT EXISTS (SELECT 1 FROM [${schema}].SchemaVersion WHERE Version = 24) INSERT [${schema}].SchemaVersion (Version) VALUES (24);
GO

-- 25: links between components (links.py, docs/egress.md#links-between-applications). An outbound destination of a
-- component can be another component assessed here, in the same or another application (another repository or
-- product). A link records the destination as the caller's configuration or the sandbox names it, the component it
-- reaches, how it was found (config: a configured name matches the other component's service, namespace or Ingress
-- host; observed: a sandbox flow to the other component's pod; llm: the link review proposed it; manual: a person
-- linked them), and its status (proposed, confirmed, rejected). The queue runner (writer login) proposes links and
-- writes confirmed ones to both sides' connectivity.yaml and NetworkPolicies; administrators, operators and the
-- calling application's product owners confirm, reject or link by hand (admin login).
IF OBJECT_ID(N'[${schema}].ComponentLink', N'U') IS NULL
CREATE TABLE [${schema}].ComponentLink (
    LinkId            int IDENTITY(1,1) NOT NULL CONSTRAINT PK_ComponentLink PRIMARY KEY,
    FromApplicationId int            NOT NULL CONSTRAINT FK_ComponentLink_From REFERENCES [${schema}].Application (ApplicationId),
    FromComponent     nvarchar(63)   NOT NULL,       -- the caller's component (its Kubernetes name)
    Destination       nvarchar(253)  NOT NULL,       -- as the caller names it (host), or as the sandbox saw it
    Port              int            NOT NULL,
    Protocol          nvarchar(10)   NOT NULL CONSTRAINT DF_ComponentLink_Protocol DEFAULT N'TCP',
    ToApplicationId   int            NULL CONSTRAINT FK_ComponentLink_To REFERENCES [${schema}].Application (ApplicationId),
    ToComponent       nvarchar(63)   NULL,           -- NULL: unresolved (looks internal, nothing matched yet)
    Method            nvarchar(20)   NOT NULL CONSTRAINT CK_ComponentLink_Method CHECK (Method IN (N'config', N'observed', N'llm', N'manual')),
    Status            nvarchar(20)   NOT NULL CONSTRAINT CK_ComponentLink_Status CHECK (Status IN (N'proposed', N'confirmed', N'rejected', N'unresolved')),
    Confidence        decimal(4,2)   NULL,
    Reason            nvarchar(1000) NULL,
    Evidence          nvarchar(max)  NULL,           -- JSON: [{"file", "line", "quote"}] and the flows
    JobId             int            NULL,
    CreatedAt         datetime2(0)   NOT NULL CONSTRAINT DF_ComponentLink_CreatedAt DEFAULT SYSUTCDATETIME(),
    DecidedBy         nvarchar(256)  NULL,
    DecidedByName     nvarchar(256)  NULL,
    DecidedAt         datetime2(0)   NULL,
    CommittedAt       datetime2(0)   NULL,
    CommitRevision    nvarchar(64)   NULL,
    CommitError       nvarchar(600)  NULL,
    CONSTRAINT UQ_ComponentLink UNIQUE (FromApplicationId, FromComponent, Destination, Port, Protocol)
);
GO
CREATE OR ALTER TRIGGER [${schema}].trComponentLinkAudit ON [${schema}].ComponentLink
AFTER UPDATE AS
BEGIN
    SET NOCOUNT ON;
    INSERT [${schema}].AuditLog (ChangedBy, ChangedByName, Via, TableName, RowId, RowName, Action, OldValues, NewValues)
    SELECT w.ChangedBy, w.ChangedByName, w.Via, N'ComponentLink', i.LinkId,
           LEFT(i.FromComponent + N' -> ' + i.Destination + N':' + CAST(i.Port AS nvarchar(5)), 200), N'update',
           (SELECT d.Status, d.ToApplicationId, d.ToComponent, d.Method, d.DecidedBy FOR JSON PATH, WITHOUT_ARRAY_WRAPPER, INCLUDE_NULL_VALUES),
           (SELECT i.Status, i.ToApplicationId, i.ToComponent, i.Method, i.DecidedBy FOR JSON PATH, WITHOUT_ARRAY_WRAPPER, INCLUDE_NULL_VALUES)
    FROM inserted i JOIN deleted d ON d.LinkId = i.LinkId
    CROSS JOIN [${schema}].fnAuditWho() w
    WHERE i.Status <> d.Status OR EXISTS (SELECT i.ToApplicationId, i.ToComponent EXCEPT SELECT d.ToApplicationId, d.ToComponent);
END;
GO
IF EXISTS (SELECT 1 FROM sys.check_constraints WHERE name = N'CK_LlmJob_Kind'
           AND parent_object_id = OBJECT_ID(N'[${schema}].LlmJob') AND definition NOT LIKE N'%link%')
    ALTER TABLE [${schema}].LlmJob DROP CONSTRAINT CK_LlmJob_Kind;
GO
IF NOT EXISTS (SELECT 1 FROM sys.check_constraints WHERE name = N'CK_LlmJob_Kind'
               AND parent_object_id = OBJECT_ID(N'[${schema}].LlmJob'))
    ALTER TABLE [${schema}].LlmJob ADD CONSTRAINT CK_LlmJob_Kind CHECK (Kind IN (N'review', N'refactor', N'egress', N'link'));
GO
CREATE OR ALTER VIEW [${schema}].vComponentLink AS
SELECT l.LinkId, l.FromApplicationId, fa.Name AS FromApplication, fa.ProductId AS FromProductId, l.FromComponent,
       l.Destination, l.Port, l.Protocol, l.ToApplicationId, ta.Name AS ToApplication, ta.ProductId AS ToProductId,
       l.ToComponent, l.Method, l.Status, l.Confidence, l.Reason, l.Evidence, l.JobId, l.CreatedAt, l.DecidedBy,
       l.DecidedByName, l.DecidedAt, l.CommittedAt, l.CommitRevision, l.CommitError,
       (SELECT TOP (1) n.Namespace FROM [${schema}].vSandboxNamespace n WHERE n.ApplicationId = l.ToApplicationId
        AND n.Variant = 0 ORDER BY n.CheckedAt DESC) AS ToNamespace,
       (SELECT TOP (1) n.Namespace FROM [${schema}].vSandboxNamespace n WHERE n.ApplicationId = l.FromApplicationId
        AND n.Variant = 0 ORDER BY n.CheckedAt DESC) AS FromNamespace
FROM [${schema}].ComponentLink l
JOIN [${schema}].Application fa ON fa.ApplicationId = l.FromApplicationId
LEFT JOIN [${schema}].Application ta ON ta.ApplicationId = l.ToApplicationId
WHERE fa.Retired = 0 AND (ta.ApplicationId IS NULL OR ta.Retired = 0);
GO
-- every component of the latest assessments, with its application, product and business unit: the candidates a
-- link can point at (names only)
CREATE OR ALTER VIEW [${schema}].vLinkCandidate AS
SELECT c.ApplicationId, a.ApplicationName, a.ProductId, a.ProductName, a.BusinessUnitName, a.RepositoryUrl, a.Rating,
       c.ComponentId, c.ComponentName, c.ProjectPath, c.Role
FROM [${schema}].vComponentLatest c
JOIN [${schema}].vApplicationLatest a ON a.ApplicationId = c.ApplicationId;
GO
GRANT SELECT, INSERT ON [${schema}].ComponentLink TO [${schema}_writer];
GRANT UPDATE ON [${schema}].ComponentLink (ToApplicationId, ToComponent, Method, Status, Confidence, Reason, Evidence, JobId,
                                           CommittedAt, CommitRevision, CommitError) TO [${schema}_writer];
GRANT SELECT ON [${schema}].vComponentLink TO [${schema}_writer];
GRANT SELECT ON [${schema}].vLinkCandidate TO [${schema}_writer];
GRANT SELECT ON [${schema}].vComponentLatest TO [${schema}_writer];
GRANT SELECT ON [${schema}].vComponentLink TO [${schema}_reader];
GRANT SELECT ON [${schema}].vLinkCandidate TO [${schema}_reader];
GRANT SELECT ON [${schema}].vComponentLink TO [${schema}_admin];
GRANT SELECT ON [${schema}].vLinkCandidate TO [${schema}_admin];
GRANT SELECT ON [${schema}].ComponentLink (LinkId, FromApplicationId, FromComponent, Destination, Port, Protocol, Status,
                                           ToApplicationId, ToComponent) TO [${schema}_admin];
GRANT INSERT ON [${schema}].ComponentLink TO [${schema}_admin];
GRANT UPDATE ON [${schema}].ComponentLink (ToApplicationId, ToComponent, Method, Status, Reason, DecidedBy, DecidedByName,
                                           DecidedAt, CommittedAt) TO [${schema}_admin];
GO
IF NOT EXISTS (SELECT 1 FROM [${schema}].SchemaVersion WHERE Version = 25) INSERT [${schema}].SchemaVersion (Version) VALUES (25);
GO
-- 26: new repositories enabled or disabled by default (OrgScan.NewReposEnabled)
IF NOT EXISTS (SELECT 1 FROM [${schema}].SchemaVersion WHERE Version = 26) INSERT [${schema}].SchemaVersion (Version) VALUES (26);
GO
-- 27: repositories processed in parallel by a full scan (OrgScan.Parallel)
IF NOT EXISTS (SELECT 1 FROM [${schema}].SchemaVersion WHERE Version = 27) INSERT [${schema}].SchemaVersion (Version) VALUES (27);
GO
-- 28: applications per folder of a repository (OrgRepository.SplitPath)
IF NOT EXISTS (SELECT 1 FROM [${schema}].SchemaVersion WHERE Version = 28) INSERT [${schema}].SchemaVersion (Version) VALUES (28);
GO
-- 29: automatic approval by the length of the LLM queue, approval for every kind, automatic rejection after a wait
-- (AutoApproveLlmJobs, AutoRejectLlmJobs)
IF NOT EXISTS (SELECT 1 FROM [${schema}].SchemaVersion WHERE Version = 29) INSERT [${schema}].SchemaVersion (Version) VALUES (29);
GO
-- 30: several LLMs at once in the LLM queue, by order and job size (SourceCredential.LlmOrder, LlmMaxTokens,
-- LlmParallel; LlmQueueSettings.LocalOrder, LocalMaxTokens for the built-in LLM)
IF NOT EXISTS (SELECT 1 FROM [${schema}].SchemaVersion WHERE Version = 30) INSERT [${schema}].SchemaVersion (Version) VALUES (30);
GO
-- 31: LLM-heavy windows of applications and components (LlmHeavyWindow, vLlmHeavyActive, fnLlmJobHeavy)
IF NOT EXISTS (SELECT 1 FROM [${schema}].SchemaVersion WHERE Version = 31) INSERT [${schema}].SchemaVersion (Version) VALUES (31);
GO
-- 32: what a running organization scan is doing, for its progress page (OrgScanRun.Activity)
IF NOT EXISTS (SELECT 1 FROM [${schema}].SchemaVersion WHERE Version = 32) INSERT [${schema}].SchemaVersion (Version) VALUES (32);
GO
-- 33: cancelling a job that is being asked (LlmJob.CancelRequestedAt/By)
IF NOT EXISTS (SELECT 1 FROM [${schema}].SchemaVersion WHERE Version = 33) INSERT [${schema}].SchemaVersion (Version) VALUES (33);
GO
-- 34: no software bills of materials (the Dependencies and licences page was removed): their tables and views go
DROP VIEW IF EXISTS [${schema}].vSbomDocumentLatest;
DROP VIEW IF EXISTS [${schema}].vSbomPackageLatest;
DROP VIEW IF EXISTS [${schema}].vSbomLatest;
DROP TABLE IF EXISTS [${schema}].SbomPackage;
DROP TABLE IF EXISTS [${schema}].ComponentSbom;
GO
IF NOT EXISTS (SELECT 1 FROM [${schema}].SchemaVersion WHERE Version = 34) INSERT [${schema}].SchemaVersion (Version) VALUES (34);
GO
-- 35: Application.SandboxEnabled (above, next to the table)
IF NOT EXISTS (SELECT 1 FROM [${schema}].SchemaVersion WHERE Version = 35) INSERT [${schema}].SchemaVersion (Version) VALUES (35);
GO
-- 36: Application.OutputRepo, OutputBranch, OutputPath and the move's state (above, next to the table)
IF NOT EXISTS (SELECT 1 FROM [${schema}].SchemaVersion WHERE Version = 36) INSERT [${schema}].SchemaVersion (Version) VALUES (36);
GO
-- 37: Application.Tags (above, next to the table)
IF NOT EXISTS (SELECT 1 FROM [${schema}].SchemaVersion WHERE Version = 37) INSERT [${schema}].SchemaVersion (Version) VALUES (37);
GO
-- 38: the database browser of Admin -> Dev databases (dbbrowse.py, admin_dbbrowse.py): every statement an administrator
-- or operator runs in an application's sandbox database (a row changed, added or deleted, a SQL statement, the database
-- deleted), recorded before it runs, with the values: these are lab databases. The trigger copies it to the change
-- history; Outcome is filled in afterwards (not audited again). The admin login reads the sandbox namespaces of an
-- application to offer its databases.
IF OBJECT_ID(N'[${schema}].DatabaseEdit', N'U') IS NULL
CREATE TABLE [${schema}].DatabaseEdit (
    DatabaseEditId int IDENTITY(1,1) NOT NULL CONSTRAINT PK_DatabaseEdit PRIMARY KEY,
    ChangedAt     datetime2(0)   NOT NULL CONSTRAINT DF_DatabaseEdit_ChangedAt DEFAULT SYSUTCDATETIME(),
    ChangedBy     nvarchar(256)  NOT NULL CONSTRAINT DF_DatabaseEdit_ChangedBy
                  DEFAULT COALESCE(CAST(SESSION_CONTEXT(N'containerizer.user') AS nvarchar(256)), ORIGINAL_LOGIN()),
    ApplicationId int            NOT NULL CONSTRAINT FK_DatabaseEdit_Application REFERENCES [${schema}].Application (ApplicationId),
    Namespace     nvarchar(63)   NOT NULL,
    Source        nvarchar(10)   NOT NULL,          -- lab: the lab service's shared server; devdb: the restored dev database
    Engine        nvarchar(20)   NOT NULL,          -- sqlserver, postgres, mysql
    Kind          nvarchar(10)   NOT NULL,          -- update, insert, delete, sql, drop
    TableName     nvarchar(300)  NULL,
    Statement     nvarchar(max)  NOT NULL,
    Outcome       nvarchar(1000) NULL,              -- rows affected or the error, once the agent answered
    CONSTRAINT CK_DatabaseEdit_Kind CHECK (Kind IN (N'update', N'insert', N'delete', N'sql', N'drop')),
    CONSTRAINT CK_DatabaseEdit_Source CHECK (Source IN (N'lab', N'devdb'))
);
GO
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'IX_DatabaseEdit_App' AND object_id = OBJECT_ID(N'[${schema}].DatabaseEdit'))
CREATE INDEX IX_DatabaseEdit_App ON [${schema}].DatabaseEdit (ApplicationId, ChangedAt DESC);
GO
CREATE OR ALTER TRIGGER [${schema}].trDatabaseEditAudit ON [${schema}].DatabaseEdit
AFTER INSERT AS
BEGIN
    SET NOCOUNT ON;
    INSERT [${schema}].AuditLog (ChangedBy, ChangedByName, Via, TableName, RowId, RowName, Action, OldValues, NewValues)
    SELECT w.ChangedBy, w.ChangedByName, w.Via, N'DatabaseEdit', i.DatabaseEditId,
           LEFT(COALESCE(a.DisplayName, a.Name, N'?') + N': ' + i.Namespace, 200), N'insert', NULL,
           (SELECT i.ApplicationId, i.Namespace, i.Source, i.Engine, i.Kind, i.TableName, i.Statement
            FOR JSON PATH, WITHOUT_ARRAY_WRAPPER, INCLUDE_NULL_VALUES)
    FROM inserted i
    LEFT JOIN [${schema}].Application a ON a.ApplicationId = i.ApplicationId
    CROSS JOIN [${schema}].fnAuditWho() w;
END;
GO
GRANT SELECT, INSERT ON [${schema}].DatabaseEdit TO [${schema}_admin];
GRANT UPDATE ON [${schema}].DatabaseEdit (Outcome) TO [${schema}_admin];
GRANT SELECT ON [${schema}].vSandboxNamespace TO [${schema}_admin];
GO
IF NOT EXISTS (SELECT 1 FROM [${schema}].SchemaVersion WHERE Version = 38) INSERT [${schema}].SchemaVersion (Version) VALUES (38);
GO

-- 39: what the latest organization scan deployed to the sandbox, per application, for the results page's migration
-- plan and Components table (webui.load_deploys): the application's sandbox switch (Application.SandboxEnabled), the
-- scan's result for it (deployed, no-a-components, sandbox-off, ...) and, from OrgRepository.LastDetail, the
-- components it put in the output repository ('deployed') and the ones it left out with why ('excluded'): one row
-- per such component, and one row with Kind NULL for every application (the switch and the scan's result alone).
-- A repository split into applications (SplitPath) has them per application folder (apps[], matched by SourceKey).
-- The reader role reads this view, never OrgRepository itself (LastDetail also holds admin-only detail).
CREATE OR ALTER VIEW [${schema}].vSandboxDeploy AS
SELECT a.ApplicationId, a.SandboxEnabled, r.ScannedAt,
       CASE WHEN r.SplitPath IS NULL THEN r.LastStatus ELSE s.status END AS ScanStatus,
       d.Kind, d.ComponentName, d.ProjectPath, d.Reason, d.Detail,
       CASE WHEN r.SplitPath IS NULL THEN JSON_QUERY(r.Detail, '$$.lab_services') ELSE s.lab END AS LabServices
FROM [${schema}].Application a
OUTER APPLY (SELECT TOP (1) o.LastStatus, o.LastScannedAt AS ScannedAt, o.SplitPath,
                    CASE WHEN ISJSON(o.LastDetail) = 1 THEN o.LastDetail END AS Detail
             FROM [${schema}].OrgRepository o
             WHERE o.RepositoryUrl = a.RepositoryUrl AND o.RemovedAt IS NULL AND o.LastScannedAt IS NOT NULL
               AND (o.SplitPath IS NOT NULL OR a.SourcePath IS NULL OR a.SourcePath IN (N'', N'.'))
             ORDER BY o.LastScannedAt DESC, o.RepositoryId DESC) r
OUTER APPLY (SELECT TOP (1) j.status, j.folder, j.lab FROM OPENJSON(CASE WHEN r.SplitPath IS NOT NULL THEN r.Detail END, '$$.apps')
             WITH (source_key nvarchar(400), status nvarchar(40), folder nvarchar(400), lab nvarchar(max) '$$.lab_services' AS JSON) j
             WHERE j.source_key = a.SourceKey) s
OUTER APPLY (
    SELECT N'deployed' AS Kind, j.component AS ComponentName, j.project AS ProjectPath, CAST(NULL AS nvarchar(1000)) AS Reason,
           CAST(NULL AS nvarchar(max)) AS Detail
    FROM OPENJSON(CASE WHEN r.SplitPath IS NULL THEN r.Detail END, '$$.components')
         WITH (component nvarchar(200), project nvarchar(400)) j
    UNION ALL
    SELECT N'excluded', j.component, NULL, j.reason, j.detail
    FROM OPENJSON(CASE WHEN r.SplitPath IS NULL THEN r.Detail END, '$$.excluded')
         WITH (component nvarchar(200), reason nvarchar(1000), detail nvarchar(max)) j
    UNION ALL
    SELECT N'deployed', j.component, j.project, NULL, NULL
    FROM OPENJSON(CASE WHEN s.folder IS NOT NULL THEN r.Detail END, '$$.components')
         WITH (component nvarchar(200), project nvarchar(400), application nvarchar(400)) j
    WHERE j.application = s.folder
    UNION ALL
    SELECT N'excluded', SUBSTRING(j.component, LEN(s.folder) + 3, 200), NULL, j.reason, j.detail
    FROM OPENJSON(CASE WHEN s.folder IS NOT NULL THEN r.Detail END, '$$.excluded')
         WITH (component nvarchar(400), reason nvarchar(1000), detail nvarchar(max)) j
    WHERE LEFT(j.component, LEN(s.folder) + 2) = s.folder + N': '
    UNION ALL
    SELECT NULL, NULL, NULL, NULL, NULL
) d
WHERE a.Retired = 0
  AND NOT EXISTS (SELECT 1 FROM [${schema}].vDisabledRepositoryUrl h WHERE h.RepositoryUrl = a.RepositoryUrl)
  AND NOT EXISTS (SELECT 1 FROM [${schema}].vDisabledApplication h WHERE h.ApplicationId = a.ApplicationId);
GO
GRANT SELECT ON [${schema}].vSandboxDeploy TO [${schema}_reader];
GO
IF NOT EXISTS (SELECT 1 FROM [${schema}].SchemaVersion WHERE Version = 39) INSERT [${schema}].SchemaVersion (Version) VALUES (39);
GO
-- 40: ratings C and D swap meaning: C is now Partial (some components must stay on Windows, the rest need at most minor
-- changes) and D Major refactoring (a framework port is needed, also when other components must stay on Windows), as
-- the partial application can run its Linux part now. The Rating titles change with the MERGE above; this rewrites,
-- once, every stored rating so history keeps its meaning. An assessment rated D (partial) stays D when its stored
-- report has a server component that needs a port (verdict rewrite), else becomes C; C (framework port) becomes D.
-- The other copies of a rating (OrgRepository.LastRating, the ratings inside LlmJob and LastDetail JSON written by
-- json.dumps) swap C and D. One transaction with SchemaVersion 40, so it never runs twice.
IF NOT EXISTS (SELECT 1 FROM [${schema}].SchemaVersion WHERE Version = 40)
BEGIN
BEGIN TRY
    BEGIN TRANSACTION;
    UPDATE x SET Rating = n.Rating,
           ReportJson = CASE WHEN ISJSON(x.ReportJson) = 1
                             THEN JSON_MODIFY(JSON_MODIFY(x.ReportJson, '$$.rating', n.Rating), '$$.rating_text',
                                  CASE n.Rating WHEN 'C' THEN N'Partial - some components must stay on Windows, the rest need at most minor changes'
                                                ELSE N'Major refactoring - framework port needed' END)
                             ELSE x.ReportJson END
    FROM [${schema}].ApplicationAssessment x
    CROSS APPLY (SELECT CASE WHEN x.Rating = 'C' THEN 'D'
                             WHEN ISJSON(x.ReportJson) = 1 AND EXISTS (
                                  SELECT 1 FROM OPENJSON(x.ReportJson, '$$.components')
                                  WITH (tier nvarchar(20) '$$.tier', verdict nvarchar(20) '$$.verdict') c
                                  WHERE c.tier IN (N'server', N'platform') AND c.verdict = N'rewrite') THEN 'D'
                             ELSE 'C' END AS Rating) n
    WHERE x.Rating IN ('C', 'D');
    UPDATE [${schema}].OrgRepository
    SET LastRating = CASE LastRating WHEN 'C' THEN 'D' WHEN 'D' THEN 'C' END
    WHERE LastRating IN ('C', 'D');
    UPDATE [${schema}].OrgRepository
    SET LastDetail = REPLACE(REPLACE(REPLACE(LastDetail, N'"rating": "C"', N'"rating": "~"'),
                                     N'"rating": "D"', N'"rating": "C"'), N'"rating": "~"', N'"rating": "D"')
    WHERE LastDetail LIKE N'%"rating": "[CD]"%';
    UPDATE [${schema}].LlmJob
    SET Payload = REPLACE(REPLACE(REPLACE(Payload, N'"rating": "C"', N'"rating": "~"'),
                                  N'"rating": "D"', N'"rating": "C"'), N'"rating": "~"', N'"rating": "D"')
    WHERE Kind = N'refactor' AND Payload LIKE N'%"rating": "[CD]"%';
    UPDATE [${schema}].LlmJob
    SET Result = REPLACE(REPLACE(REPLACE(REPLACE(REPLACE(REPLACE(REPLACE(REPLACE(REPLACE(Result,
                     N'"rating": "C"', N'"rating": "~"'), N'"rating": "D"', N'"rating": "C"'), N'"rating": "~"', N'"rating": "D"'),
                     N'"rating_before": "C"', N'"rating_before": "~"'), N'"rating_before": "D"', N'"rating_before": "C"'),
                     N'"rating_before": "~"', N'"rating_before": "D"'),
                     N'"rating_after": "C"', N'"rating_after": "~"'), N'"rating_after": "D"', N'"rating_after": "C"'),
                     N'"rating_after": "~"', N'"rating_after": "D"')
    WHERE Kind = N'refactor' AND Result LIKE N'%"rating%": "[CD]"%';
    INSERT [${schema}].SchemaVersion (Version) VALUES (40);
    COMMIT;
END TRY
BEGIN CATCH
    IF @@TRANCOUNT > 0 ROLLBACK;
    THROW;
END CATCH;
END;
GO
-- 41: the LLM queue runner takes an LLM request per LLM call, not per job (llmqueue.Slots): a job that builds,
-- verifies or deploys holds no LLM. How many jobs it works on at once is a setting of its own (JobsAtOnce; 0:
-- automatic, every LLM request at once plus one). What a running job's LLM call does now, for the queue page
-- (writer login, the runner): CallState 'waiting' for a free request or 'asking' CallLlm since CallSince; NULL: no
-- call in progress (the job prepares, builds, verifies or deploys).
IF COL_LENGTH(N'[${schema}].LlmQueueSettings', N'JobsAtOnce') IS NULL
    ALTER TABLE [${schema}].LlmQueueSettings ADD JobsAtOnce tinyint NOT NULL
        CONSTRAINT DF_LlmQueueSettings_JobsAtOnce DEFAULT 0
        CONSTRAINT CK_LlmQueueSettings_JobsAtOnce CHECK (JobsAtOnce BETWEEN 0 AND 32);
GO
IF COL_LENGTH(N'[${schema}].LlmJob', N'CallState') IS NULL
    ALTER TABLE [${schema}].LlmJob ADD CallState nvarchar(10) NULL
        CONSTRAINT CK_LlmJob_CallState CHECK (CallState IN (N'waiting', N'asking')),
        CallLlm nvarchar(400) NULL, CallSince datetime2(0) NULL;
GO
GRANT UPDATE ON [${schema}].LlmJob (CallState, CallLlm, CallSince) TO [${schema}_writer];
GO
CREATE OR ALTER TRIGGER [${schema}].trLlmQueueSettingsAudit ON [${schema}].LlmQueueSettings
AFTER INSERT, UPDATE, DELETE AS
BEGIN
    SET NOCOUNT ON;
    INSERT [${schema}].AuditLog (ChangedBy, ChangedByName, Via, TableName, RowId, RowName, Action, OldValues, NewValues)
    SELECT w.ChangedBy, w.ChangedByName, w.Via, N'LlmQueueSettings', COALESCE(i.SettingsId, d.SettingsId), N'LLM queue',
           CASE WHEN d.SettingsId IS NULL THEN N'insert' WHEN i.SettingsId IS NULL THEN N'delete' ELSE N'update' END,
           CASE WHEN d.SettingsId IS NOT NULL THEN (SELECT d.Paused, d.WindowDays, d.WindowStart, d.WindowEnd, d.OnlyWhenIdle,
                d.MaxLoadPerCpu, d.Parallel, d.ApproveKinds, d.ApproveMinTokens, d.ApproveMaxQueued, d.RejectAfterHours,
                d.LocalOrder, d.LocalMaxTokens, d.JobsAtOnce FOR JSON PATH, WITHOUT_ARRAY_WRAPPER, INCLUDE_NULL_VALUES) END,
           CASE WHEN i.SettingsId IS NOT NULL THEN (SELECT i.Paused, i.WindowDays, i.WindowStart, i.WindowEnd, i.OnlyWhenIdle,
                i.MaxLoadPerCpu, i.Parallel, i.ApproveKinds, i.ApproveMinTokens, i.ApproveMaxQueued, i.RejectAfterHours,
                i.LocalOrder, i.LocalMaxTokens, i.JobsAtOnce FOR JSON PATH, WITHOUT_ARRAY_WRAPPER, INCLUDE_NULL_VALUES) END
    FROM inserted i FULL OUTER JOIN deleted d ON d.SettingsId = i.SettingsId
    CROSS JOIN [${schema}].fnAuditWho() w
    WHERE d.SettingsId IS NULL OR i.SettingsId IS NULL
       OR EXISTS (SELECT i.Paused, i.WindowDays, i.WindowStart, i.WindowEnd, i.OnlyWhenIdle, i.MaxLoadPerCpu, i.Parallel,
                         i.ApproveKinds, i.ApproveMinTokens, i.ApproveMaxQueued, i.RejectAfterHours, i.LocalOrder, i.LocalMaxTokens,
                         i.JobsAtOnce
                  EXCEPT SELECT d.Paused, d.WindowDays, d.WindowStart, d.WindowEnd, d.OnlyWhenIdle, d.MaxLoadPerCpu, d.Parallel,
                         d.ApproveKinds, d.ApproveMinTokens, d.ApproveMaxQueued, d.RejectAfterHours, d.LocalOrder, d.LocalMaxTokens,
                         d.JobsAtOnce);
END;
GO
IF NOT EXISTS (SELECT 1 FROM [${schema}].SchemaVersion WHERE Version = 41) INSERT [${schema}].SchemaVersion (Version) VALUES (41);
GO

-- 42: a "Make it A" order's patched copy runs in place, in its application's own folder and namespace (variant.py,
-- in_place in the order's Result.sandbox), no longer as <app>-refactor-<job> beside it. vSandboxNamespace keeps one
-- row per namespace: Variant = 1 when a Make it A patch runs in it (egress reviews it like an A application), Own = 1
-- when it is the application's own namespace (its sandbox checks, or a patch running in place; links.py reads these),
-- and the latest of the sandbox check and the order's state as its Status.
CREATE OR ALTER VIEW [${schema}].vSandboxNamespace AS
SELECT y.Namespace, y.ApplicationId, y.Variant, y.CheckedAt, y.Status, y.Own
FROM (SELECT x.Namespace, x.ApplicationId,
             CAST(MAX(x.Variant) OVER (PARTITION BY x.Namespace) AS bit) AS Variant,
             CAST(MAX(x.Own) OVER (PARTITION BY x.Namespace) AS bit) AS Own,
             x.CheckedAt, x.Status,
             ROW_NUMBER() OVER (PARTITION BY x.Namespace ORDER BY x.CheckedAt DESC, x.Variant) AS k
      FROM (SELECT s.Namespace, s.ApplicationId, 0 AS Variant, 1 AS Own, s.CheckedAt, s.Status,
                   ROW_NUMBER() OVER (PARTITION BY s.Namespace ORDER BY s.CheckedAt DESC, s.CheckId DESC) AS n
            FROM [${schema}].SandboxCheck s
            UNION ALL
            SELECT CAST(JSON_VALUE(j.Result, '$$.sandbox.namespace') AS nvarchar(63)), COALESCE(j.ApplicationId, a.ApplicationId),
                   1, CASE WHEN JSON_VALUE(j.Result, '$$.sandbox.in_place') = N'true' THEN 1 ELSE 0 END, j.FinishedAt,
                   CASE WHEN JSON_VALUE(j.Result, '$$.sandbox.status') = N'running' THEN N'healthy'
                        ELSE CAST(JSON_VALUE(j.Result, '$$.sandbox.status') AS nvarchar(20)) END, 1
            FROM [${schema}].LlmJob j LEFT JOIN [${schema}].Application a ON a.SourceKey = j.SourceKey
            WHERE j.Kind = N'refactor' AND j.Status = N'answered' AND JSON_VALUE(j.Result, '$$.sandbox.namespace') IS NOT NULL
              AND JSON_VALUE(j.Result, '$$.sandbox.removed_at') IS NULL) x
      WHERE x.n = 1 AND x.ApplicationId IS NOT NULL) y
WHERE y.k = 1;
GO
IF NOT EXISTS (SELECT 1 FROM [${schema}].SchemaVersion WHERE Version = 42) INSERT [${schema}].SchemaVersion (Version) VALUES (42);
GO

-- 43: LLM token usage for the long run (llmusage.py): one row per call an LLM answered, with the tokens the LLM
-- reported in its answer (not estimates; a cached answer or a failed call costs nothing and has no row), the
-- application (its ApplicationId, or its SourceKey, resolved in the views), the component, the feature (assessment,
-- refactor-queued, sandbox-tester, ...), the backend and model, and the LLM queue job or the scan it was made for.
-- vLlmUsage adds the application's name, product and business unit as they are mapped now; vLlmUsageDaily sums
-- it by day. The scan worker and the LLM queue runner write it (writer); Grafana reads only the two views
-- (role usage, login cz_grafana on the appliance), as do the reader and admin roles.
IF OBJECT_ID(N'[${schema}].LlmUsage', N'U') IS NULL
CREATE TABLE [${schema}].LlmUsage (
    UsageId       bigint IDENTITY(1,1) NOT NULL CONSTRAINT PK_LlmUsage PRIMARY KEY,
    At            datetime2(0)   NOT NULL CONSTRAINT DF_LlmUsage_At DEFAULT SYSUTCDATETIME(),
    SourceKey     nvarchar(400)  NULL,               -- as Application.SourceKey
    ApplicationId int            NULL,
    Component     nvarchar(200)  NULL,
    Repository    nvarchar(400)  NULL,               -- the repository's label, for calls of no known application
    Feature       nvarchar(60)   NOT NULL,
    Backend       nvarchar(20)   NULL,               -- api, cli, openai
    Model         nvarchar(200)  NULL,
    InputTokens   int            NOT NULL,
    OutputTokens  int            NOT NULL,
    CostUsd       decimal(12, 5) NULL,
    CostKnown     bit            NULL,               -- 0: no price is known for the model (a self-hosted one)
    Seconds       decimal(9, 1)  NULL,
    JobId         int            NULL,               -- the LLM queue job (cz.LlmJob) it was asked for
    ScanName      nvarchar(200)  NULL,
    Runner        nvarchar(256)  NULL                -- the process: worker, llm-queue (and its name)
);
GO
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'IX_LlmUsage_At' AND object_id = OBJECT_ID(N'[${schema}].LlmUsage'))
    CREATE INDEX IX_LlmUsage_At ON [${schema}].LlmUsage (At)
        INCLUDE (ApplicationId, SourceKey, Feature, Model, InputTokens, OutputTokens, CostUsd);
GO
CREATE OR ALTER VIEW [${schema}].vLlmUsage AS
SELECT u.UsageId, u.At, CAST(u.At AS date) AS Day, ap.ApplicationId,
       COALESCE(ap.DisplayName, ap.Name, u.Repository, N'(no application)') AS ApplicationName,
       p.ProductId, COALESCE(p.Name, N'(no product)') AS ProductName,
       bu.BusinessUnitId, COALESCE(bu.Name, N'(no business unit)') AS BusinessUnitName,
       u.Component, u.Feature, u.Backend, u.Model, u.InputTokens, u.OutputTokens,
       u.InputTokens + u.OutputTokens AS Tokens, u.CostUsd, u.CostKnown, u.Seconds, u.JobId, u.ScanName
FROM [${schema}].LlmUsage u
LEFT JOIN [${schema}].Application ap
       ON ap.ApplicationId = COALESCE(u.ApplicationId,
                                      (SELECT x.ApplicationId FROM [${schema}].Application x WHERE x.SourceKey = u.SourceKey))
LEFT JOIN [${schema}].Product p ON p.ProductId = ap.ProductId
LEFT JOIN [${schema}].BusinessUnit bu ON bu.BusinessUnitId = p.BusinessUnitId;
GO
CREATE OR ALTER VIEW [${schema}].vLlmUsageDaily AS
SELECT Day, ApplicationId, ApplicationName, ProductId, ProductName, BusinessUnitId, BusinessUnitName, Feature, Model,
       COUNT(*) AS Calls, SUM(CAST(InputTokens AS bigint)) AS InputTokens, SUM(CAST(OutputTokens AS bigint)) AS OutputTokens,
       SUM(CAST(Tokens AS bigint)) AS Tokens, SUM(CostUsd) AS CostUsd, SUM(Seconds) AS Seconds
FROM [${schema}].vLlmUsage
GROUP BY Day, ApplicationId, ApplicationName, ProductId, ProductName, BusinessUnitId, BusinessUnitName, Feature, Model;
GO
IF DATABASE_PRINCIPAL_ID(N'${schema}_usage') IS NULL CREATE ROLE [${schema}_usage];
GO
GRANT INSERT ON [${schema}].LlmUsage TO [${schema}_writer];
GRANT SELECT ON [${schema}].vLlmUsage TO [${schema}_usage];
GRANT SELECT ON [${schema}].vLlmUsageDaily TO [${schema}_usage];
GRANT SELECT ON [${schema}].vLlmUsage TO [${schema}_reader];
GRANT SELECT ON [${schema}].vLlmUsageDaily TO [${schema}_reader];
GRANT SELECT ON [${schema}].vLlmUsage TO [${schema}_admin];
GRANT SELECT ON [${schema}].vLlmUsageDaily TO [${schema}_admin];
GO
IF NOT EXISTS (SELECT 1 FROM [${schema}].SchemaVersion WHERE Version = 43) INSERT [${schema}].SchemaVersion (Version) VALUES (43);
GO
IF NOT EXISTS (SELECT 1 FROM [${schema}].SchemaVersion WHERE Version = 44) INSERT [${schema}].SchemaVersion (Version) VALUES (44);
GO

-- 45: the Windows Task Scheduler jobs the latest assessment of each application found in its repository, their cron
-- schedule and the CronJob each became (assessment.json "scheduled_tasks", schedules.report), for the results page
CREATE OR ALTER VIEW [${schema}].vScheduledTaskLatest AS
SELECT aa.ApplicationId, aa.AssessmentId, aa.AssessedAt, JSON_QUERY(aa.ReportJson, '$$.scheduled_tasks') AS ScheduledTasksJson
FROM [${schema}].ApplicationAssessment aa
WHERE aa.AssessmentId = (SELECT MAX(x.AssessmentId) FROM [${schema}].ApplicationAssessment x WHERE x.ApplicationId = aa.ApplicationId);
GO
GRANT SELECT ON [${schema}].vScheduledTaskLatest TO [${schema}_reader];
GRANT SELECT ON [${schema}].vScheduledTaskLatest TO [${schema}_writer];
GO
IF NOT EXISTS (SELECT 1 FROM [${schema}].SchemaVersion WHERE Version = 45) INSERT [${schema}].SchemaVersion (Version) VALUES (45);
GO

-- 46: users and roles managed on the admin pages (CONTAINERIZER_ROLE_SOURCE=ui, userroles.py, admin_users.py).
-- UserAccount: everyone who signed in, by the provider's stable subject (sub); AdminAtSignIn says whether the
-- CONTAINERIZER_ADMINS rules matched at that sign-in (administrators come from the configuration only).
-- RoleAssignment: a viewer, operator or product owner role, of a known user or of an e-mail address of someone who
-- has not signed in yet (bound to their subject at their first sign-in with that verified address, then matched by
-- the subject only). A product owner row has one scope: a business unit or a product, by id (deleting it deletes
-- the scope). There is no admin role here: the CHECK refuses it. The admin login writes; the trigger records every
-- change, with the administrator who made it, in the change history.
IF OBJECT_ID(N'[${schema}].UserAccount', N'U') IS NULL
CREATE TABLE [${schema}].UserAccount (
    UserAccountId int IDENTITY(1,1) NOT NULL CONSTRAINT PK_UserAccount PRIMARY KEY,
    Issuer        nvarchar(300)  NOT NULL,
    Subject       nvarchar(255)  NOT NULL,
    Email         nvarchar(256)  NULL,               -- e-mail / UPN from the last sign-in (shown, never matched)
    DisplayName   nvarchar(256)  NULL,
    AdminAtSignIn bit            NOT NULL CONSTRAINT DF_UserAccount_AdminAtSignIn DEFAULT 0,
    FirstSeenAt   datetime2(0)   NOT NULL CONSTRAINT DF_UserAccount_FirstSeenAt DEFAULT SYSUTCDATETIME(),
    LastSignInAt  datetime2(0)   NOT NULL CONSTRAINT DF_UserAccount_LastSignInAt DEFAULT SYSUTCDATETIME(),
    CONSTRAINT UQ_UserAccount_Subject UNIQUE (Issuer, Subject)
);
GO
IF OBJECT_ID(N'[${schema}].RoleAssignment', N'U') IS NULL
CREATE TABLE [${schema}].RoleAssignment (
    RoleAssignmentId int IDENTITY(1,1) NOT NULL CONSTRAINT PK_RoleAssignment PRIMARY KEY,
    UserAccountId  int            NULL CONSTRAINT FK_RoleAssignment_UserAccount REFERENCES [${schema}].UserAccount (UserAccountId),
    PendingEmail   nvarchar(256)  NULL,
    Role           nvarchar(20)   NOT NULL CONSTRAINT CK_RoleAssignment_Role CHECK (Role IN (N'viewer', N'operator', N'product-owner')),
    BusinessUnitId int            NULL CONSTRAINT FK_RoleAssignment_BusinessUnit
                                  REFERENCES [${schema}].BusinessUnit (BusinessUnitId) ON DELETE CASCADE,
    ProductId      int            NULL CONSTRAINT FK_RoleAssignment_Product
                                  REFERENCES [${schema}].Product (ProductId) ON DELETE CASCADE,
    Note           nvarchar(400)  NULL,
    AssignedBy     nvarchar(256)  NOT NULL CONSTRAINT DF_RoleAssignment_AssignedBy
                                  DEFAULT COALESCE(CAST(SESSION_CONTEXT(N'containerizer.user') AS nvarchar(256)), ORIGINAL_LOGIN()),
    AssignedAt     datetime2(0)   NOT NULL CONSTRAINT DF_RoleAssignment_AssignedAt DEFAULT SYSUTCDATETIME(),
    CONSTRAINT CK_RoleAssignment_Who CHECK ((UserAccountId IS NOT NULL AND PendingEmail IS NULL)
                                            OR (UserAccountId IS NULL AND PendingEmail LIKE N'_%@_%')),
    CONSTRAINT CK_RoleAssignment_Scope CHECK (
        (Role = N'product-owner' AND ((BusinessUnitId IS NOT NULL AND ProductId IS NULL) OR (BusinessUnitId IS NULL AND ProductId IS NOT NULL)))
        OR (Role <> N'product-owner' AND BusinessUnitId IS NULL AND ProductId IS NULL))
);
GO
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'UX_RoleAssignment_User' AND object_id = OBJECT_ID(N'[${schema}].RoleAssignment'))
    CREATE UNIQUE INDEX UX_RoleAssignment_User ON [${schema}].RoleAssignment (UserAccountId, Role, BusinessUnitId, ProductId)
        WHERE UserAccountId IS NOT NULL;
GO
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'UX_RoleAssignment_Pending' AND object_id = OBJECT_ID(N'[${schema}].RoleAssignment'))
    CREATE UNIQUE INDEX UX_RoleAssignment_Pending ON [${schema}].RoleAssignment (PendingEmail, Role, BusinessUnitId, ProductId)
        WHERE PendingEmail IS NOT NULL;
GO
CREATE OR ALTER TRIGGER [${schema}].trRoleAssignmentAudit ON [${schema}].RoleAssignment
AFTER INSERT, UPDATE, DELETE AS
BEGIN
    SET NOCOUNT ON;
    INSERT [${schema}].AuditLog (ChangedBy, ChangedByName, Via, TableName, RowId, RowName, Action, OldValues, NewValues)
    SELECT w.ChangedBy, w.ChangedByName, w.Via, N'RoleAssignment', COALESCE(i.RoleAssignmentId, d.RoleAssignmentId),
           LEFT(COALESCE(iu.Email, iu.DisplayName, i.PendingEmail, du.Email, du.DisplayName, d.PendingEmail, N'?')
                + N': ' + COALESCE(i.Role, d.Role), 200),
           CASE WHEN d.RoleAssignmentId IS NULL THEN N'insert' WHEN i.RoleAssignmentId IS NULL THEN N'delete' ELSE N'update' END,
           CASE WHEN d.RoleAssignmentId IS NOT NULL THEN (SELECT COALESCE(du.Email, du.DisplayName) AS [User], d.PendingEmail, d.Role,
                COALESCE(db.Name, N'#' + CAST(d.BusinessUnitId AS nvarchar(12))) AS BusinessUnit,
                COALESCE(dp.Name, N'#' + CAST(d.ProductId AS nvarchar(12))) AS Product, d.Note
                FOR JSON PATH, WITHOUT_ARRAY_WRAPPER, INCLUDE_NULL_VALUES) END,
           CASE WHEN i.RoleAssignmentId IS NOT NULL THEN (SELECT COALESCE(iu.Email, iu.DisplayName) AS [User], i.PendingEmail, i.Role,
                COALESCE(ib.Name, N'#' + CAST(i.BusinessUnitId AS nvarchar(12))) AS BusinessUnit,
                COALESCE(ip.Name, N'#' + CAST(i.ProductId AS nvarchar(12))) AS Product, i.Note
                FOR JSON PATH, WITHOUT_ARRAY_WRAPPER, INCLUDE_NULL_VALUES) END
    FROM inserted i FULL OUTER JOIN deleted d ON d.RoleAssignmentId = i.RoleAssignmentId
    LEFT JOIN [${schema}].UserAccount iu ON iu.UserAccountId = i.UserAccountId
    LEFT JOIN [${schema}].UserAccount du ON du.UserAccountId = d.UserAccountId
    LEFT JOIN [${schema}].BusinessUnit ib ON ib.BusinessUnitId = i.BusinessUnitId
    LEFT JOIN [${schema}].BusinessUnit db ON db.BusinessUnitId = d.BusinessUnitId
    LEFT JOIN [${schema}].Product ip ON ip.ProductId = i.ProductId
    LEFT JOIN [${schema}].Product dp ON dp.ProductId = d.ProductId
    CROSS JOIN [${schema}].fnAuditWho() w
    WHERE d.RoleAssignmentId IS NULL OR i.RoleAssignmentId IS NULL
       OR EXISTS (SELECT i.UserAccountId, i.PendingEmail, i.Role, i.BusinessUnitId, i.ProductId, i.Note
                  EXCEPT SELECT d.UserAccountId, d.PendingEmail, d.Role, d.BusinessUnitId, d.ProductId, d.Note);
END;
GO
GRANT SELECT, INSERT ON [${schema}].UserAccount TO [${schema}_admin];
GRANT UPDATE ON [${schema}].UserAccount (Email, DisplayName, AdminAtSignIn, LastSignInAt) TO [${schema}_admin];
GRANT SELECT, INSERT, DELETE ON [${schema}].RoleAssignment TO [${schema}_admin];
GRANT UPDATE ON [${schema}].RoleAssignment (UserAccountId, PendingEmail, Note) TO [${schema}_admin];
GO
IF NOT EXISTS (SELECT 1 FROM [${schema}].SchemaVersion WHERE Version = 46) INSERT [${schema}].SchemaVersion (Version) VALUES (46);
GO
IF NOT EXISTS (SELECT 1 FROM [${schema}].SchemaVersion WHERE Version = 47) INSERT [${schema}].SchemaVersion (Version) VALUES (47);
GO
IF NOT EXISTS (SELECT 1 FROM [${schema}].SchemaVersion WHERE Version = 48) INSERT [${schema}].SchemaVersion (Version) VALUES (48);
GO
IF NOT EXISTS (SELECT 1 FROM [${schema}].SchemaVersion WHERE Version = 49) INSERT [${schema}].SchemaVersion (Version) VALUES (49);
GO

-- 50: developers (Admin -> Developers, developers.py). Every organization scan run reads the commit authors of the last
-- six months from the provider's API, per repository, and keeps who committed where and when last. Administrators map
-- developers to business units; the page then suggests the business unit of the repositories and products nobody
-- mapped, from the business units of the people who commit to them. Ignored: a service account or bot, left out.
IF OBJECT_ID(N'[${schema}].Developer', N'U') IS NULL
CREATE TABLE [${schema}].Developer (
    DeveloperId    int IDENTITY(1,1) NOT NULL CONSTRAINT PK_Developer PRIMARY KEY,
    Email          nvarchar(256) NOT NULL CONSTRAINT UQ_Developer_Email UNIQUE,   -- lower case, from the commits
    Name           nvarchar(200) NULL,                                            -- the author name of the latest commit
    BusinessUnitId int           NULL CONSTRAINT FK_Developer_BusinessUnit
                                 REFERENCES [${schema}].BusinessUnit (BusinessUnitId) ON DELETE SET NULL,  -- set by people
    Ignored        bit           NOT NULL CONSTRAINT DF_Developer_Ignored DEFAULT 0,                     -- set by people
    Note           nvarchar(400) NULL,                                                                   -- set by people
    FirstSeenAt    datetime2(0)  NOT NULL CONSTRAINT DF_Developer_FirstSeenAt DEFAULT SYSUTCDATETIME(),
    LastCommitAt   datetime2(0)  NULL
);
GO
-- one row per developer and repository: commits in the six months before the repository's HistoryAt, and the newest
-- commit ever seen (only ever moves forward)
IF OBJECT_ID(N'[${schema}].DeveloperRepository', N'U') IS NULL
CREATE TABLE [${schema}].DeveloperRepository (
    DeveloperId   int NOT NULL CONSTRAINT FK_DeveloperRepository_Developer
                  REFERENCES [${schema}].Developer (DeveloperId) ON DELETE CASCADE,
    RepositoryId  int NOT NULL CONSTRAINT FK_DeveloperRepository_Repository
                  REFERENCES [${schema}].OrgRepository (RepositoryId) ON DELETE CASCADE,
    Commits       int NOT NULL CONSTRAINT DF_DeveloperRepository_Commits DEFAULT 0,
    FirstSeenAt   datetime2(0) NOT NULL CONSTRAINT DF_DeveloperRepository_FirstSeenAt DEFAULT SYSUTCDATETIME(),
    LastCommitAt  datetime2(0) NOT NULL,
    CONSTRAINT PK_DeveloperRepository PRIMARY KEY (DeveloperId, RepositoryId)
);
GO
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'IX_DeveloperRepository_Repository' AND object_id = OBJECT_ID(N'[${schema}].DeveloperRepository'))
CREATE INDEX IX_DeveloperRepository_Repository ON [${schema}].DeveloperRepository (RepositoryId) INCLUDE (Commits, LastCommitAt);
GO
-- when the repository's commit authors were read last, the newest commit then, and why reading them failed
IF COL_LENGTH(N'[${schema}].OrgRepository', N'HistoryAt') IS NULL
ALTER TABLE [${schema}].OrgRepository ADD HistoryAt datetime2(0) NULL, HistoryCommitAt datetime2(0) NULL,
    HistoryError nvarchar(400) NULL;
GO
-- the product of a project (Azure DevOps project, GitLab subgroup): at first one product per project, made by the
-- organization scan (AutoMapProjects) once the project has an assessed application; afterwards as administrators set it.
-- ProductMappedAt NULL: nobody decided yet; set with ProductId NULL: no product for this project.
IF COL_LENGTH(N'[${schema}].OrgProject', N'ProductId') IS NULL
ALTER TABLE [${schema}].OrgProject ADD ProductId int NULL CONSTRAINT FK_OrgProject_Product
    REFERENCES [${schema}].Product (ProductId) ON DELETE SET NULL, ProductMappedAt datetime2(0) NULL;
GO
-- when the application was mapped to its project's product automatically (once: a mapping people change stays)
IF COL_LENGTH(N'[${schema}].Application', N'ProductAutoAt') IS NULL
ALTER TABLE [${schema}].Application ADD ProductAutoAt datetime2(0) NULL;
GO
CREATE OR ALTER TRIGGER [${schema}].trDeveloperAudit ON [${schema}].Developer
AFTER UPDATE, DELETE AS
BEGIN
    SET NOCOUNT ON;
    INSERT [${schema}].AuditLog (ChangedBy, ChangedByName, Via, TableName, RowId, RowName, Action, OldValues, NewValues)
    SELECT w.ChangedBy, w.ChangedByName, w.Via, N'Developer', COALESCE(i.DeveloperId, d.DeveloperId), COALESCE(i.Email, d.Email),
           CASE WHEN i.DeveloperId IS NULL THEN N'delete' ELSE N'update' END,
           (SELECT (SELECT b.Name FROM [${schema}].BusinessUnit b WHERE b.BusinessUnitId = d.BusinessUnitId) AS BusinessUnit,
                   d.Ignored, d.Note FOR JSON PATH, WITHOUT_ARRAY_WRAPPER, INCLUDE_NULL_VALUES),
           CASE WHEN i.DeveloperId IS NOT NULL THEN (SELECT (SELECT b.Name FROM [${schema}].BusinessUnit b
                WHERE b.BusinessUnitId = i.BusinessUnitId) AS BusinessUnit, i.Ignored, i.Note
                FOR JSON PATH, WITHOUT_ARRAY_WRAPPER, INCLUDE_NULL_VALUES) END
    FROM deleted d LEFT JOIN inserted i ON i.DeveloperId = d.DeveloperId
    CROSS JOIN [${schema}].fnAuditWho() w
    WHERE i.DeveloperId IS NULL
       OR EXISTS (SELECT i.BusinessUnitId, i.Ignored, i.Note EXCEPT SELECT d.BusinessUnitId, d.Ignored, d.Note);
END;
GO
-- Projects: found by a scan, disabled or enabled again by people, mapped to a product, and leaving the organization.
CREATE OR ALTER TRIGGER [${schema}].trOrgProjectAudit ON [${schema}].OrgProject
AFTER INSERT, UPDATE, DELETE AS
BEGIN
    SET NOCOUNT ON;
    INSERT [${schema}].AuditLog (ChangedBy, ChangedByName, Via, TableName, RowId, RowName, Action, OldValues, NewValues)
    SELECT w.ChangedBy, w.ChangedByName, w.Via, N'OrgProject', COALESCE(i.ProjectId, d.ProjectId), COALESCE(i.Name, d.Name),
           CASE WHEN d.ProjectId IS NULL THEN N'insert' WHEN i.ProjectId IS NULL THEN N'delete' ELSE N'update' END,
           CASE WHEN d.ProjectId IS NOT NULL THEN (SELECT COALESCE(d.AdminState, N'enabled') AS Setting, d.AdminNote AS Note,
                CAST(CASE WHEN d.RemovedAt IS NULL THEN 0 ELSE 1 END AS bit) AS Removed,
                (SELECT p.Name FROM [${schema}].Product p WHERE p.ProductId = d.ProductId) AS Product,
                (SELECT s.Name FROM [${schema}].OrgScan s WHERE s.ScanId = d.ScanId) AS OrgScan
                FOR JSON PATH, WITHOUT_ARRAY_WRAPPER, INCLUDE_NULL_VALUES) END,
           CASE WHEN i.ProjectId IS NOT NULL THEN (SELECT COALESCE(i.AdminState, N'enabled') AS Setting, i.AdminNote AS Note,
                CAST(CASE WHEN i.RemovedAt IS NULL THEN 0 ELSE 1 END AS bit) AS Removed,
                (SELECT p.Name FROM [${schema}].Product p WHERE p.ProductId = i.ProductId) AS Product,
                (SELECT s.Name FROM [${schema}].OrgScan s WHERE s.ScanId = i.ScanId) AS OrgScan
                FOR JSON PATH, WITHOUT_ARRAY_WRAPPER, INCLUDE_NULL_VALUES) END
    FROM inserted i FULL OUTER JOIN deleted d ON d.ProjectId = i.ProjectId
    CROSS JOIN [${schema}].fnAuditWho() w
    WHERE d.ProjectId IS NULL OR i.ProjectId IS NULL
       OR EXISTS (SELECT i.AdminState, i.AdminNote, CASE WHEN i.RemovedAt IS NULL THEN 0 ELSE 1 END, i.ProductId,
                         CASE WHEN i.ProductMappedAt IS NULL THEN 0 ELSE 1 END
                  EXCEPT SELECT d.AdminState, d.AdminNote, CASE WHEN d.RemovedAt IS NULL THEN 0 ELSE 1 END, d.ProductId,
                         CASE WHEN d.ProductMappedAt IS NULL THEN 0 ELSE 1 END);
END;
GO
-- One product per project, as a starting point: for every project nobody decided on yet (enabled, still listed) that has
-- an assessed application, the product of the same name (made when there is none); then the applications nobody mapped
-- (and that were never mapped automatically) of the projects with a product get it. Run by the scan worker after every
-- run and by the admin pages after a project's product changes. A mapping people made is never changed.
CREATE OR ALTER PROCEDURE [${schema}].AutoMapProjects AS
BEGIN
    SET NOCOUNT ON;
    SET XACT_ABORT ON;
    BEGIN TRANSACTION;
    DECLARE @todo TABLE (ProjectId int PRIMARY KEY, ProductName nvarchar(200) NOT NULL);
    INSERT @todo (ProjectId, ProductName)
    SELECT p.ProjectId, LEFT(REPLACE(p.Name, N'--', N'/'), 200)
    FROM [${schema}].OrgProject p WITH (UPDLOCK, HOLDLOCK)
    WHERE p.ProductMappedAt IS NULL AND p.RemovedAt IS NULL AND p.AdminState IS NULL AND p.Name <> N'_'
      AND EXISTS (SELECT 1 FROM [${schema}].OrgRepository r
                  JOIN [${schema}].Application a ON a.RepositoryUrl = r.RepositoryUrl
                  WHERE r.ScanId = p.ScanId AND r.ProjectName = p.Name AND r.RemovedAt IS NULL AND a.Retired = 0);
    INSERT [${schema}].Product (Name, Description)
    SELECT DISTINCT t.ProductName, N'Made from the project ' + t.ProductName + N' by the organization scan'
    FROM @todo t WHERE NOT EXISTS (SELECT 1 FROM [${schema}].Product x WITH (UPDLOCK, HOLDLOCK) WHERE x.Name = t.ProductName);
    UPDATE p SET ProductId = x.ProductId, ProductMappedAt = SYSUTCDATETIME()
    FROM [${schema}].OrgProject p JOIN @todo t ON t.ProjectId = p.ProjectId
    JOIN [${schema}].Product x ON x.Name = t.ProductName;
    UPDATE a SET ProductId = m.ProductId, ProductAutoAt = SYSUTCDATETIME()
    FROM [${schema}].Application a
    CROSS APPLY (SELECT TOP (1) p.ProductId FROM [${schema}].OrgRepository r
                 JOIN [${schema}].OrgProject p ON p.ScanId = r.ScanId AND p.Name = r.ProjectName
                 WHERE r.RepositoryUrl = a.RepositoryUrl AND r.RemovedAt IS NULL AND p.ProductId IS NOT NULL
                 ORDER BY r.LastSeenAt DESC, r.RepositoryId) m
    WHERE a.ProductId IS NULL AND a.ProductAutoAt IS NULL;
    COMMIT;
END;
GO
GRANT SELECT, INSERT ON [${schema}].Developer TO [${schema}_writer];
GRANT UPDATE ON [${schema}].Developer (Name, LastCommitAt) TO [${schema}_writer];
GRANT SELECT, INSERT, UPDATE, DELETE ON [${schema}].DeveloperRepository TO [${schema}_writer];
GRANT UPDATE ON [${schema}].OrgRepository (HistoryAt, HistoryCommitAt, HistoryError) TO [${schema}_writer];
GRANT EXECUTE ON [${schema}].AutoMapProjects TO [${schema}_writer];
GRANT SELECT ON [${schema}].Developer TO [${schema}_admin];
GRANT UPDATE ON [${schema}].Developer (BusinessUnitId, Ignored, Note) TO [${schema}_admin];
GRANT SELECT ON [${schema}].DeveloperRepository TO [${schema}_admin];
GRANT UPDATE ON [${schema}].OrgProject (ProductId, ProductMappedAt) TO [${schema}_admin];
GRANT UPDATE ON [${schema}].Application (ProductAutoAt) TO [${schema}_admin];
GRANT EXECUTE ON [${schema}].AutoMapProjects TO [${schema}_admin];
GO
IF NOT EXISTS (SELECT 1 FROM [${schema}].SchemaVersion WHERE Version = 50) INSERT [${schema}].SchemaVersion (Version) VALUES (50);
GO

-- 51: the application's ID in another system (a CMDB, a portfolio tool), set by administrators; a repository can declare
-- it in metadata.json at its root ({"applicationId": "<id>"}), which the organization scan reads into
-- OrgRepository.ExternalAppId (appmeta.py). Admin -> Applications -> External IDs proposes linking the IDs no
-- application has yet.
IF COL_LENGTH(N'[${schema}].Application', N'ExternalId') IS NULL
ALTER TABLE [${schema}].Application ADD ExternalId nvarchar(100) NULL;
GO
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'IX_Application_ExternalId' AND object_id = OBJECT_ID(N'[${schema}].Application'))
CREATE INDEX IX_Application_ExternalId ON [${schema}].Application (ExternalId) WHERE ExternalId IS NOT NULL;
GO
IF COL_LENGTH(N'[${schema}].OrgRepository', N'ExternalAppId') IS NULL
ALTER TABLE [${schema}].OrgRepository ADD ExternalAppId nvarchar(100) NULL, ExternalAppIdAt datetime2(0) NULL;
GO
-- (with the external ID: 51)
CREATE OR ALTER TRIGGER [${schema}].trApplicationAudit ON [${schema}].Application
AFTER INSERT, UPDATE, DELETE AS
BEGIN
    SET NOCOUNT ON;
    INSERT [${schema}].AuditLog (ChangedBy, ChangedByName, Via, TableName, RowId, RowName, Action, OldValues, NewValues)
    SELECT w.ChangedBy, w.ChangedByName, w.Via, N'Application', COALESCE(i.ApplicationId, d.ApplicationId),
           COALESCE(i.DisplayName, i.Name, d.DisplayName, d.Name),
           CASE WHEN d.ApplicationId IS NULL THEN N'insert' WHEN i.ApplicationId IS NULL THEN N'delete' ELSE N'update' END,
           CASE WHEN d.ApplicationId IS NOT NULL THEN (SELECT d.Name, d.DisplayName, d.Description, d.Owner, d.Retired, d.SandboxEnabled,
                d.OutputRepo, d.OutputBranch, d.OutputPath, d.Tags, d.DeployMode, d.SandboxDebug, d.ExternalId,
                (SELECT p.Name FROM [${schema}].Product p WHERE p.ProductId = d.ProductId) AS Product
                FOR JSON PATH, WITHOUT_ARRAY_WRAPPER, INCLUDE_NULL_VALUES) END,
           CASE WHEN i.ApplicationId IS NOT NULL THEN (SELECT i.Name, i.DisplayName, i.Description, i.Owner, i.Retired, i.SandboxEnabled,
                i.OutputRepo, i.OutputBranch, i.OutputPath, i.Tags, i.DeployMode, i.SandboxDebug, i.ExternalId,
                (SELECT p.Name FROM [${schema}].Product p WHERE p.ProductId = i.ProductId) AS Product
                FOR JSON PATH, WITHOUT_ARRAY_WRAPPER, INCLUDE_NULL_VALUES) END
    FROM inserted i FULL OUTER JOIN deleted d ON d.ApplicationId = i.ApplicationId
    CROSS JOIN [${schema}].fnAuditWho() w
    WHERE d.ApplicationId IS NULL OR i.ApplicationId IS NULL
       OR EXISTS (SELECT i.Name, i.DisplayName, i.Description, i.Owner, i.Retired, i.SandboxEnabled, i.ProductId,
                         i.OutputRepo, i.OutputBranch, i.OutputPath, i.Tags, i.DeployMode, i.SandboxDebug, i.ExternalId
                  EXCEPT SELECT d.Name, d.DisplayName, d.Description, d.Owner, d.Retired, d.SandboxEnabled, d.ProductId,
                         d.OutputRepo, d.OutputBranch, d.OutputPath, d.Tags, d.DeployMode, d.SandboxDebug, d.ExternalId);
END;
GO
-- An application of a repository no scan assessed (yet), for its declared external ID: the scan adopts it by its
-- SourceKey (<repository URL>#, the whole repository) when it assesses the repository.
CREATE OR ALTER PROCEDURE [${schema}].AddRepositoryApplication @RepositoryId int, @ExternalId nvarchar(100) AS
BEGIN
    SET NOCOUNT ON;
    SET XACT_ABORT ON;
    DECLARE @id int = NULL;
    BEGIN TRANSACTION;
    DECLARE @url nvarchar(400), @name nvarchar(200);
    SELECT @url = RepositoryUrl, @name = COALESCE(AppName, Name) FROM [${schema}].OrgRepository
    WHERE RepositoryId = @RepositoryId AND RemovedAt IS NULL AND RepositoryUrl IS NOT NULL;
    IF @url IS NOT NULL
    BEGIN
        SELECT @id = ApplicationId FROM [${schema}].Application WITH (UPDLOCK, HOLDLOCK) WHERE SourceKey = @url + N'#';
        IF @id IS NULL
        BEGIN
            INSERT [${schema}].Application (SourceKey, Name, RepositoryUrl, SourcePath, ExternalId)
            VALUES (@url + N'#', @name, @url, N'.', @ExternalId);
            SET @id = SCOPE_IDENTITY();
        END
        ELSE
            UPDATE [${schema}].Application SET ExternalId = @ExternalId WHERE ApplicationId = @id;
    END
    COMMIT;
    SELECT @id AS ApplicationId;
END;
GO
-- Forget an application (Admin -> Applications -> the application, administrators): everything recorded about it is
-- deleted (assessments, findings, components, sandbox checks, LLM jobs and usage, egress and link decisions, dev
-- database, sandbox database edits) and its repository is disabled, so the next scan removes its files from the output
-- repository and no scan assesses it again until an administrator enables it. The change history keeps the deletion.
CREATE OR ALTER PROCEDURE [${schema}].ForgetApplication @ApplicationId int, @Namespace nvarchar(63) = NULL,
    @Note nvarchar(400) = NULL AS
BEGIN
    SET NOCOUNT ON;
    SET XACT_ABORT ON;
    BEGIN TRANSACTION;
    DECLARE @url nvarchar(400), @key nvarchar(400);
    SELECT @url = RepositoryUrl, @key = SourceKey FROM [${schema}].Application WITH (UPDLOCK, HOLDLOCK)
    WHERE ApplicationId = @ApplicationId;
    IF @key IS NULL
    BEGIN
        ROLLBACK;
        RETURN;
    END
    IF @url IS NOT NULL
        UPDATE [${schema}].OrgRepository SET AdminState = N'disabled', AdminNote = LEFT(COALESCE(@Note, N'application forgotten'), 400)
        WHERE RepositoryUrl = @url AND RemovedAt IS NULL;
    DELETE [${schema}].ComponentLink WHERE FromApplicationId = @ApplicationId;
    UPDATE [${schema}].ComponentLink SET ToApplicationId = NULL WHERE ToApplicationId = @ApplicationId;
    DELETE [${schema}].EgressDecision WHERE ApplicationId = @ApplicationId;
    IF @Namespace IS NOT NULL
        DELETE [${schema}].EgressFlow WHERE Namespace = @Namespace;
    DELETE [${schema}].DatabaseEdit WHERE ApplicationId = @ApplicationId;
    DELETE [${schema}].DevDatabase WHERE ApplicationId = @ApplicationId;
    DELETE [${schema}].LlmHeavyWindow WHERE ApplicationId = @ApplicationId;
    DELETE [${schema}].LlmJob WHERE ApplicationId = @ApplicationId OR SourceKey = @key;
    DELETE [${schema}].LlmUsage WHERE ApplicationId = @ApplicationId OR SourceKey = @key;
    DELETE [${schema}].SandboxCheck WHERE ApplicationId = @ApplicationId;
    DELETE [${schema}].InventoryItem WHERE ApplicationId = @ApplicationId;      -- (schema 60)
    DELETE [${schema}].ApplicationAssessment WHERE ApplicationId = @ApplicationId;  -- and, cascaded, what hangs off them
    DELETE [${schema}].Component WHERE ApplicationId = @ApplicationId;
    DELETE [${schema}].Application WHERE ApplicationId = @ApplicationId;
    COMMIT;
END;
GO
GRANT UPDATE ON [${schema}].Application (ExternalId) TO [${schema}_admin];
GRANT UPDATE ON [${schema}].OrgRepository (ExternalAppId, ExternalAppIdAt) TO [${schema}_writer];
GRANT EXECUTE ON [${schema}].AddRepositoryApplication TO [${schema}_admin];
GRANT EXECUTE ON [${schema}].ForgetApplication TO [${schema}_admin];
GO
IF NOT EXISTS (SELECT 1 FROM [${schema}].SchemaVersion WHERE Version = 51) INSERT [${schema}].SchemaVersion (Version) VALUES (51);
GO

-- 52: files from the secret store for a repository's applications, set by administrators (Admin -> Repositories ->
-- the repository): SecretFilesPath is where each component mounts its optional Secret <component>-files (every key a
-- file, base64 in the store; on the appliance an OpenBao entry apps/<namespace>/<component>-files). NULL: off.
IF COL_LENGTH(N'[${schema}].OrgRepository', N'SecretFilesPath') IS NULL
ALTER TABLE [${schema}].OrgRepository ADD SecretFilesPath nvarchar(200) NULL;
GO
-- (with SecretFilesPath: 52)
CREATE OR ALTER VIEW [${schema}].vOrgRepository AS
SELECT r.RepositoryId, r.ScanId, r.ProjectName, r.Name, r.ExternalId, r.CloneUrl, r.WebUrl, r.RepositoryUrl,
       r.DefaultBranch, r.AppName, r.LastActivityAt, r.FirstSeenAt, r.FirstRunId, r.LastSeenAt, r.RemovedAt,
       r.AdminState, r.AdminNote, r.SkipStatus, r.SkipReason, r.LastStatus, r.LastReason, r.LastCommit, r.LastCommitAt,
       r.LastRating, r.LastScannedAt, r.LastRunId, r.LastSeconds, r.LastDetail, r.Enabled, r.SplitPath, r.SecretFilesPath,
       p.ProjectId, p.AdminState AS ProjectState, p.AdminNote AS ProjectNote,
       COALESCE(r.LastCommitAt, r.LastActivityAt) AS LatestCommitAt,
       CAST(CASE WHEN r.RemovedAt IS NULL AND r.Enabled = 1 AND p.AdminState IS NULL THEN 1 ELSE 0 END AS bit) AS Active
FROM [${schema}].OrgRepository r
LEFT JOIN [${schema}].OrgProject p ON p.ScanId = r.ScanId AND p.Name = r.ProjectName;
GO
-- (with SecretFilesPath: 52)
CREATE OR ALTER TRIGGER [${schema}].trOrgRepositoryAudit ON [${schema}].OrgRepository
AFTER INSERT, UPDATE, DELETE AS
BEGIN
    SET NOCOUNT ON;
    INSERT [${schema}].AuditLog (ChangedBy, ChangedByName, Via, TableName, RowId, RowName, Action, OldValues, NewValues)
    SELECT w.ChangedBy, w.ChangedByName, w.Via, N'OrgRepository', COALESCE(i.RepositoryId, d.RepositoryId),
           COALESCE(CASE WHEN i.ProjectName = N'_' THEN i.Name ELSE i.ProjectName + N'/' + i.Name END,
                    CASE WHEN d.ProjectName = N'_' THEN d.Name ELSE d.ProjectName + N'/' + d.Name END),
           CASE WHEN d.RepositoryId IS NULL THEN N'insert' WHEN i.RepositoryId IS NULL THEN N'delete' ELSE N'update' END,
           CASE WHEN d.RepositoryId IS NOT NULL THEN (SELECT COALESCE(d.AdminState, N'automatic') AS Setting, d.AdminNote AS Note,
                COALESCE(d.SplitPath, N'whole repository') AS Applications, d.SecretFilesPath AS SecretFiles, d.SkipReason AS Skipped, CAST(CASE WHEN d.RemovedAt IS NULL THEN 0 ELSE 1 END AS bit) AS Removed,
                (SELECT s.Name FROM [${schema}].OrgScan s WHERE s.ScanId = d.ScanId) AS OrgScan
                FOR JSON PATH, WITHOUT_ARRAY_WRAPPER, INCLUDE_NULL_VALUES) END,
           CASE WHEN i.RepositoryId IS NOT NULL THEN (SELECT COALESCE(i.AdminState, N'automatic') AS Setting, i.AdminNote AS Note,
                COALESCE(i.SplitPath, N'whole repository') AS Applications, i.SecretFilesPath AS SecretFiles, i.SkipReason AS Skipped, CAST(CASE WHEN i.RemovedAt IS NULL THEN 0 ELSE 1 END AS bit) AS Removed,
                (SELECT s.Name FROM [${schema}].OrgScan s WHERE s.ScanId = i.ScanId) AS OrgScan
                FOR JSON PATH, WITHOUT_ARRAY_WRAPPER, INCLUDE_NULL_VALUES) END
    FROM inserted i FULL OUTER JOIN deleted d ON d.RepositoryId = i.RepositoryId
    CROSS JOIN [${schema}].fnAuditWho() w
    WHERE d.RepositoryId IS NULL OR i.RepositoryId IS NULL
       OR EXISTS (SELECT i.AdminState, i.AdminNote, i.SkipStatus, i.SkipReason, CASE WHEN i.RemovedAt IS NULL THEN 0 ELSE 1 END,
                         i.ProjectName, i.Name, i.SplitPath, i.SecretFilesPath
                  EXCEPT SELECT d.AdminState, d.AdminNote, d.SkipStatus, d.SkipReason, CASE WHEN d.RemovedAt IS NULL THEN 0 ELSE 1 END,
                         d.ProjectName, d.Name, d.SplitPath, d.SecretFilesPath);
END;
GO
GRANT UPDATE ON [${schema}].OrgRepository (SecretFilesPath) TO [${schema}_admin];
GO
IF NOT EXISTS (SELECT 1 FROM [${schema}].SchemaVersion WHERE Version = 52) INSERT [${schema}].SchemaVersion (Version) VALUES (52);
GO

-- 53: Hidden: an administrator hid a deprecated repository (Admin -> Repositories -> Hide). It is disabled as well (never
-- processed, results hidden) and listed only under Hidden and on its project's page, like a disabled project's ones.
-- vOrgRepository.IsHidden: those, and the automatic skips the provider's API shows (archived, empty, fork, stale, filtered).
IF COL_LENGTH(N'[${schema}].OrgRepository', N'Hidden') IS NULL
ALTER TABLE [${schema}].OrgRepository ADD Hidden bit NOT NULL CONSTRAINT DF_OrgRepository_Hidden DEFAULT 0;
GO
IF NOT EXISTS (SELECT 1 FROM sys.check_constraints WHERE name = N'CK_OrgRepository_Hidden'
               AND parent_object_id = OBJECT_ID(N'[${schema}].OrgRepository'))
ALTER TABLE [${schema}].OrgRepository ADD CONSTRAINT CK_OrgRepository_Hidden CHECK (Hidden = 0 OR AdminState = N'disabled');
GO
-- (with Hidden: 53)
CREATE OR ALTER VIEW [${schema}].vOrgRepository AS
SELECT r.RepositoryId, r.ScanId, r.ProjectName, r.Name, r.ExternalId, r.CloneUrl, r.WebUrl, r.RepositoryUrl,
       r.DefaultBranch, r.AppName, r.LastActivityAt, r.FirstSeenAt, r.FirstRunId, r.LastSeenAt, r.RemovedAt,
       r.AdminState, r.AdminNote, r.SkipStatus, r.SkipReason, r.LastStatus, r.LastReason, r.LastCommit, r.LastCommitAt,
       r.LastRating, r.LastScannedAt, r.LastRunId, r.LastSeconds, r.LastDetail, r.Enabled, r.SplitPath, r.SecretFilesPath, r.Hidden,
       p.ProjectId, p.AdminState AS ProjectState, p.AdminNote AS ProjectNote,
       COALESCE(r.LastCommitAt, r.LastActivityAt) AS LatestCommitAt,
       CAST(CASE WHEN r.RemovedAt IS NULL AND r.Enabled = 1 AND p.AdminState IS NULL THEN 1 ELSE 0 END AS bit) AS Active,
       -- listed only under Hidden: hidden by an administrator, or an automatic skip the provider's API shows (archived,
       -- empty, fork, stale, filtered: org.META_SKIPS) that no administrator overrode
       CAST(CASE WHEN r.Hidden = 1 OR (COALESCE(r.AdminState, N'') <> N'enabled' AND r.SkipStatus IN (N'skipped-archived',
                 N'skipped-empty', N'skipped-fork', N'skipped-stale', N'skipped-filter', N'skipped-output'))
                 THEN 1 ELSE 0 END AS bit) AS IsHidden
FROM [${schema}].OrgRepository r
LEFT JOIN [${schema}].OrgProject p ON p.ScanId = r.ScanId AND p.Name = r.ProjectName;
GO
-- (with Hidden: 53)
CREATE OR ALTER TRIGGER [${schema}].trOrgRepositoryAudit ON [${schema}].OrgRepository
AFTER INSERT, UPDATE, DELETE AS
BEGIN
    SET NOCOUNT ON;
    INSERT [${schema}].AuditLog (ChangedBy, ChangedByName, Via, TableName, RowId, RowName, Action, OldValues, NewValues)
    SELECT w.ChangedBy, w.ChangedByName, w.Via, N'OrgRepository', COALESCE(i.RepositoryId, d.RepositoryId),
           COALESCE(CASE WHEN i.ProjectName = N'_' THEN i.Name ELSE i.ProjectName + N'/' + i.Name END,
                    CASE WHEN d.ProjectName = N'_' THEN d.Name ELSE d.ProjectName + N'/' + d.Name END),
           CASE WHEN d.RepositoryId IS NULL THEN N'insert' WHEN i.RepositoryId IS NULL THEN N'delete' ELSE N'update' END,
           CASE WHEN d.RepositoryId IS NOT NULL THEN (SELECT COALESCE(d.AdminState, N'automatic') AS Setting, d.AdminNote AS Note,
                COALESCE(d.SplitPath, N'whole repository') AS Applications, d.SecretFilesPath AS SecretFiles, d.SkipReason AS Skipped, d.Hidden AS Hidden, CAST(CASE WHEN d.RemovedAt IS NULL THEN 0 ELSE 1 END AS bit) AS Removed,
                (SELECT s.Name FROM [${schema}].OrgScan s WHERE s.ScanId = d.ScanId) AS OrgScan
                FOR JSON PATH, WITHOUT_ARRAY_WRAPPER, INCLUDE_NULL_VALUES) END,
           CASE WHEN i.RepositoryId IS NOT NULL THEN (SELECT COALESCE(i.AdminState, N'automatic') AS Setting, i.AdminNote AS Note,
                COALESCE(i.SplitPath, N'whole repository') AS Applications, i.SecretFilesPath AS SecretFiles, i.SkipReason AS Skipped, i.Hidden AS Hidden, CAST(CASE WHEN i.RemovedAt IS NULL THEN 0 ELSE 1 END AS bit) AS Removed,
                (SELECT s.Name FROM [${schema}].OrgScan s WHERE s.ScanId = i.ScanId) AS OrgScan
                FOR JSON PATH, WITHOUT_ARRAY_WRAPPER, INCLUDE_NULL_VALUES) END
    FROM inserted i FULL OUTER JOIN deleted d ON d.RepositoryId = i.RepositoryId
    CROSS JOIN [${schema}].fnAuditWho() w
    WHERE d.RepositoryId IS NULL OR i.RepositoryId IS NULL
       OR EXISTS (SELECT i.AdminState, i.AdminNote, i.SkipStatus, i.SkipReason, CASE WHEN i.RemovedAt IS NULL THEN 0 ELSE 1 END,
                         i.ProjectName, i.Name, i.SplitPath, i.SecretFilesPath, i.Hidden
                  EXCEPT SELECT d.AdminState, d.AdminNote, d.SkipStatus, d.SkipReason, CASE WHEN d.RemovedAt IS NULL THEN 0 ELSE 1 END,
                         d.ProjectName, d.Name, d.SplitPath, d.SecretFilesPath, d.Hidden);
END;
GO
GRANT UPDATE ON [${schema}].OrgRepository (Hidden) TO [${schema}_admin];
GO
IF NOT EXISTS (SELECT 1 FROM [${schema}].SchemaVersion WHERE Version = 53) INSERT [${schema}].SchemaVersion (Version) VALUES (53);
GO

-- 54: the results page shows administrators and operators the end of a failing component's container log (LogTail,
-- redacted when the check took it), read with the admin login; the reader role still cannot read it.
GRANT SELECT ON [${schema}].SandboxCheck (CheckId, ApplicationId, ComponentId, CheckedAt, LogTail) TO [${schema}_admin];
GO
IF NOT EXISTS (SELECT 1 FROM [${schema}].SchemaVersion WHERE Version = 54) INSERT [${schema}].SchemaVersion (Version) VALUES (54);
GO

-- 55: IgnoreDockerfiles: an administrator says the repository's Dockerfiles (and Compose files) are for development
-- tools only (Admin -> Repositories -> Dockerfiles in the repository). The organization scan then assesses its source
-- and generates the Dockerfiles, as for a repository without them, instead of skipping it or moving it from its
-- Dockerfiles (replatform.py).
IF COL_LENGTH(N'[${schema}].OrgRepository', N'IgnoreDockerfiles') IS NULL
ALTER TABLE [${schema}].OrgRepository ADD IgnoreDockerfiles bit NOT NULL CONSTRAINT DF_OrgRepository_IgnoreDockerfiles DEFAULT 0;
GO
-- (with IgnoreDockerfiles: 55)
CREATE OR ALTER VIEW [${schema}].vOrgRepository AS
SELECT r.RepositoryId, r.ScanId, r.ProjectName, r.Name, r.ExternalId, r.CloneUrl, r.WebUrl, r.RepositoryUrl,
       r.DefaultBranch, r.AppName, r.LastActivityAt, r.FirstSeenAt, r.FirstRunId, r.LastSeenAt, r.RemovedAt,
       r.AdminState, r.AdminNote, r.SkipStatus, r.SkipReason, r.LastStatus, r.LastReason, r.LastCommit, r.LastCommitAt,
       r.LastRating, r.LastScannedAt, r.LastRunId, r.LastSeconds, r.LastDetail, r.Enabled, r.SplitPath, r.SecretFilesPath, r.Hidden, r.IgnoreDockerfiles,
       p.ProjectId, p.AdminState AS ProjectState, p.AdminNote AS ProjectNote,
       COALESCE(r.LastCommitAt, r.LastActivityAt) AS LatestCommitAt,
       CAST(CASE WHEN r.RemovedAt IS NULL AND r.Enabled = 1 AND p.AdminState IS NULL THEN 1 ELSE 0 END AS bit) AS Active,
       -- listed only under Hidden: hidden by an administrator, or an automatic skip the provider's API shows (archived,
       -- empty, fork, stale, filtered: org.META_SKIPS) that no administrator overrode
       CAST(CASE WHEN r.Hidden = 1 OR (COALESCE(r.AdminState, N'') <> N'enabled' AND r.SkipStatus IN (N'skipped-archived',
                 N'skipped-empty', N'skipped-fork', N'skipped-stale', N'skipped-filter', N'skipped-output'))
                 THEN 1 ELSE 0 END AS bit) AS IsHidden
FROM [${schema}].OrgRepository r
LEFT JOIN [${schema}].OrgProject p ON p.ScanId = r.ScanId AND p.Name = r.ProjectName;
GO
-- (with IgnoreDockerfiles: 55)
CREATE OR ALTER TRIGGER [${schema}].trOrgRepositoryAudit ON [${schema}].OrgRepository
AFTER INSERT, UPDATE, DELETE AS
BEGIN
    SET NOCOUNT ON;
    INSERT [${schema}].AuditLog (ChangedBy, ChangedByName, Via, TableName, RowId, RowName, Action, OldValues, NewValues)
    SELECT w.ChangedBy, w.ChangedByName, w.Via, N'OrgRepository', COALESCE(i.RepositoryId, d.RepositoryId),
           COALESCE(CASE WHEN i.ProjectName = N'_' THEN i.Name ELSE i.ProjectName + N'/' + i.Name END,
                    CASE WHEN d.ProjectName = N'_' THEN d.Name ELSE d.ProjectName + N'/' + d.Name END),
           CASE WHEN d.RepositoryId IS NULL THEN N'insert' WHEN i.RepositoryId IS NULL THEN N'delete' ELSE N'update' END,
           CASE WHEN d.RepositoryId IS NOT NULL THEN (SELECT COALESCE(d.AdminState, N'automatic') AS Setting, d.AdminNote AS Note,
                COALESCE(d.SplitPath, N'whole repository') AS Applications, d.SecretFilesPath AS SecretFiles, d.SkipReason AS Skipped, d.Hidden AS Hidden, d.IgnoreDockerfiles AS IgnoreDockerfiles, d.DisabledParts AS NotInUse, CAST(CASE WHEN d.RemovedAt IS NULL THEN 0 ELSE 1 END AS bit) AS Removed,
                (SELECT s.Name FROM [${schema}].OrgScan s WHERE s.ScanId = d.ScanId) AS OrgScan
                FOR JSON PATH, WITHOUT_ARRAY_WRAPPER, INCLUDE_NULL_VALUES) END,
           CASE WHEN i.RepositoryId IS NOT NULL THEN (SELECT COALESCE(i.AdminState, N'automatic') AS Setting, i.AdminNote AS Note,
                COALESCE(i.SplitPath, N'whole repository') AS Applications, i.SecretFilesPath AS SecretFiles, i.SkipReason AS Skipped, i.Hidden AS Hidden, i.IgnoreDockerfiles AS IgnoreDockerfiles, i.DisabledParts AS NotInUse, CAST(CASE WHEN i.RemovedAt IS NULL THEN 0 ELSE 1 END AS bit) AS Removed,
                (SELECT s.Name FROM [${schema}].OrgScan s WHERE s.ScanId = i.ScanId) AS OrgScan
                FOR JSON PATH, WITHOUT_ARRAY_WRAPPER, INCLUDE_NULL_VALUES) END
    FROM inserted i FULL OUTER JOIN deleted d ON d.RepositoryId = i.RepositoryId
    CROSS JOIN [${schema}].fnAuditWho() w
    WHERE d.RepositoryId IS NULL OR i.RepositoryId IS NULL
       OR EXISTS (SELECT i.AdminState, i.AdminNote, i.SkipStatus, i.SkipReason, CASE WHEN i.RemovedAt IS NULL THEN 0 ELSE 1 END,
                         i.ProjectName, i.Name, i.SplitPath, i.SecretFilesPath, i.Hidden, i.IgnoreDockerfiles, i.DisabledParts
                  EXCEPT SELECT d.AdminState, d.AdminNote, d.SkipStatus, d.SkipReason, CASE WHEN d.RemovedAt IS NULL THEN 0 ELSE 1 END,
                         d.ProjectName, d.Name, d.SplitPath, d.SecretFilesPath, d.Hidden, d.IgnoreDockerfiles, d.DisabledParts);
END;
GO
GRANT UPDATE ON [${schema}].OrgRepository (IgnoreDockerfiles) TO [${schema}_admin];
GO
IF NOT EXISTS (SELECT 1 FROM [${schema}].SchemaVersion WHERE Version = 55) INSERT [${schema}].SchemaVersion (Version) VALUES (55);
GO

-- 56: Product.ExternalId: the product's ID in another system (a CMDB, a portfolio tool). Every application with that ID
-- (its own Application.ExternalId, else the applicationId its repository's metadata.json declares) belongs to the
-- product: MapProductExternalIds maps them. Administrators set it (Admin -> Products -> the product).
IF COL_LENGTH(N'[${schema}].Product', N'ExternalId') IS NULL
ALTER TABLE [${schema}].Product ADD ExternalId nvarchar(100) NULL;
GO
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'UX_Product_ExternalId' AND object_id = OBJECT_ID(N'[${schema}].Product'))
CREATE UNIQUE INDEX UX_Product_ExternalId ON [${schema}].Product (ExternalId) WHERE ExternalId IS NOT NULL;
GO
-- (with ExternalId: 56)
CREATE OR ALTER TRIGGER [${schema}].trProductAudit ON [${schema}].Product
AFTER INSERT, UPDATE, DELETE AS
BEGIN
    SET NOCOUNT ON;
    INSERT [${schema}].AuditLog (ChangedBy, ChangedByName, Via, TableName, RowId, RowName, Action, OldValues, NewValues)
    SELECT w.ChangedBy, w.ChangedByName, w.Via, N'Product', COALESCE(i.ProductId, d.ProductId), COALESCE(i.Name, d.Name),
           CASE WHEN d.ProductId IS NULL THEN N'insert' WHEN i.ProductId IS NULL THEN N'delete' ELSE N'update' END,
           CASE WHEN d.ProductId IS NOT NULL THEN (SELECT d.Name, d.Description, d.Owner, d.InfoUrl, d.ExternalId,
                (SELECT b.Name FROM [${schema}].BusinessUnit b WHERE b.BusinessUnitId = d.BusinessUnitId) AS BusinessUnit
                FOR JSON PATH, WITHOUT_ARRAY_WRAPPER, INCLUDE_NULL_VALUES) END,
           CASE WHEN i.ProductId IS NOT NULL THEN (SELECT i.Name, i.Description, i.Owner, i.InfoUrl, i.ExternalId,
                (SELECT b.Name FROM [${schema}].BusinessUnit b WHERE b.BusinessUnitId = i.BusinessUnitId) AS BusinessUnit
                FOR JSON PATH, WITHOUT_ARRAY_WRAPPER, INCLUDE_NULL_VALUES) END
    FROM inserted i FULL OUTER JOIN deleted d ON d.ProductId = i.ProductId
    CROSS JOIN [${schema}].fnAuditWho() w
    WHERE d.ProductId IS NULL OR i.ProductId IS NULL
       OR EXISTS (SELECT i.Name, i.Description, i.Owner, i.InfoUrl, i.BusinessUnitId, i.ExternalId
                  EXCEPT SELECT d.Name, d.Description, d.Owner, d.InfoUrl, d.BusinessUnitId, d.ExternalId);
END;
GO
-- The applications whose ID (Application.ExternalId, else the one their repository declares) is a product's
-- ExternalId get that product. @ProductId: an administrator just set that product's ID, so all of its applications
-- move to it now. Without it (AutoMapProjects: after every scan run, and when an application's ID changes) only the
-- applications nobody mapped, or mapped automatically, move: a mapping people made later is kept.
CREATE OR ALTER PROCEDURE [${schema}].MapProductExternalIds @ProductId int = NULL AS
BEGIN
    SET NOCOUNT ON;
    UPDATE a SET ProductId = x.ProductId, ProductAutoAt = SYSUTCDATETIME()
    FROM [${schema}].Application a
    CROSS APPLY (SELECT COALESCE(a.ExternalId, (SELECT TOP (1) r.ExternalAppId FROM [${schema}].OrgRepository r
                                                WHERE r.RepositoryUrl = a.RepositoryUrl AND r.RemovedAt IS NULL
                                                  AND r.ExternalAppId IS NOT NULL
                                                ORDER BY r.LastSeenAt DESC, r.RepositoryId)) AS Id) e
    JOIN [${schema}].Product x ON x.ExternalId = e.Id
    WHERE a.Retired = 0 AND (a.ProductId IS NULL OR a.ProductId <> x.ProductId)
      AND (x.ProductId = @ProductId OR (@ProductId IS NULL AND (a.ProductId IS NULL OR a.ProductAutoAt IS NOT NULL)));
END;
GO
-- (with MapProductExternalIds: 56) the products' external IDs first: they are more specific than the project
CREATE OR ALTER PROCEDURE [${schema}].AutoMapProjects AS
BEGIN
    SET NOCOUNT ON;
    SET XACT_ABORT ON;
    BEGIN TRANSACTION;
    EXEC [${schema}].MapProductExternalIds;
    DECLARE @todo TABLE (ProjectId int PRIMARY KEY, ProductName nvarchar(200) NOT NULL);
    INSERT @todo (ProjectId, ProductName)
    SELECT p.ProjectId, LEFT(REPLACE(p.Name, N'--', N'/'), 200)
    FROM [${schema}].OrgProject p WITH (UPDLOCK, HOLDLOCK)
    WHERE p.ProductMappedAt IS NULL AND p.RemovedAt IS NULL AND p.AdminState IS NULL AND p.Name <> N'_'
      AND EXISTS (SELECT 1 FROM [${schema}].OrgRepository r
                  JOIN [${schema}].Application a ON a.RepositoryUrl = r.RepositoryUrl
                  WHERE r.ScanId = p.ScanId AND r.ProjectName = p.Name AND r.RemovedAt IS NULL AND a.Retired = 0);
    INSERT [${schema}].Product (Name, Description)
    SELECT DISTINCT t.ProductName, N'Made from the project ' + t.ProductName + N' by the organization scan'
    FROM @todo t WHERE NOT EXISTS (SELECT 1 FROM [${schema}].Product x WITH (UPDLOCK, HOLDLOCK) WHERE x.Name = t.ProductName);
    UPDATE p SET ProductId = x.ProductId, ProductMappedAt = SYSUTCDATETIME()
    FROM [${schema}].OrgProject p JOIN @todo t ON t.ProjectId = p.ProjectId
    JOIN [${schema}].Product x ON x.Name = t.ProductName;
    UPDATE a SET ProductId = m.ProductId, ProductAutoAt = SYSUTCDATETIME()
    FROM [${schema}].Application a
    CROSS APPLY (SELECT TOP (1) p.ProductId FROM [${schema}].OrgRepository r
                 JOIN [${schema}].OrgProject p ON p.ScanId = r.ScanId AND p.Name = r.ProjectName
                 WHERE r.RepositoryUrl = a.RepositoryUrl AND r.RemovedAt IS NULL AND p.ProductId IS NOT NULL
                 ORDER BY r.LastSeenAt DESC, r.RepositoryId) m
    WHERE a.ProductId IS NULL AND a.ProductAutoAt IS NULL;
    COMMIT;
END;
GO
GRANT EXECUTE ON [${schema}].MapProductExternalIds TO [${schema}_admin];
GO
IF NOT EXISTS (SELECT 1 FROM [${schema}].SchemaVersion WHERE Version = 56) INSERT [${schema}].SchemaVersion (Version) VALUES (56);
GO

-- 57: a repository the organization lists but whose content the scan's token may not read (its own permissions, or its
-- project's: Azure DevOps TF401027) is an automatic skip, skipped-no-access, listed only under Hidden. Every scan
-- tries again, so it comes back once the token may read it.
CREATE OR ALTER VIEW [${schema}].vOrgRepository AS
SELECT r.RepositoryId, r.ScanId, r.ProjectName, r.Name, r.ExternalId, r.CloneUrl, r.WebUrl, r.RepositoryUrl,
       r.DefaultBranch, r.AppName, r.LastActivityAt, r.FirstSeenAt, r.FirstRunId, r.LastSeenAt, r.RemovedAt,
       r.AdminState, r.AdminNote, r.SkipStatus, r.SkipReason, r.LastStatus, r.LastReason, r.LastCommit, r.LastCommitAt,
       r.LastRating, r.LastScannedAt, r.LastRunId, r.LastSeconds, r.LastDetail, r.Enabled, r.SplitPath, r.SecretFilesPath, r.Hidden, r.IgnoreDockerfiles, r.DisabledParts,
       p.ProjectId, p.AdminState AS ProjectState, p.AdminNote AS ProjectNote,
       COALESCE(r.LastCommitAt, r.LastActivityAt) AS LatestCommitAt,
       CAST(CASE WHEN r.RemovedAt IS NULL AND r.Enabled = 1 AND p.AdminState IS NULL THEN 1 ELSE 0 END AS bit) AS Active,
       -- listed only under Hidden: hidden by an administrator, or an automatic skip the provider's API shows (archived,
       -- empty, fork, stale, filtered: org.META_SKIPS), or a clone the provider refused (no access), that no
       -- administrator overrode
       CAST(CASE WHEN r.Hidden = 1 OR (COALESCE(r.AdminState, N'') <> N'enabled' AND r.SkipStatus IN (N'skipped-archived',
                 N'skipped-empty', N'skipped-fork', N'skipped-stale', N'skipped-filter', N'skipped-output',
                 N'skipped-no-access'))
                 THEN 1 ELSE 0 END AS bit) AS IsHidden
FROM [${schema}].OrgRepository r
LEFT JOIN [${schema}].OrgProject p ON p.ScanId = r.ScanId AND p.Name = r.ProjectName;
GO
IF NOT EXISTS (SELECT 1 FROM [${schema}].SchemaVersion WHERE Version = 57) INSERT [${schema}].SchemaVersion (Version) VALUES (57);
GO

-- 58: the trends page with working Make it A patches (trends.with_patch) matches a patch with the scan it was
-- made for: the scanned commit in the history view.
CREATE OR ALTER VIEW [${schema}].vAssessmentHistory AS
SELECT aa.AssessmentId, aa.ApplicationId, COALESCE(a.DisplayName, a.Name) AS ApplicationName,
       p.ProductId, p.Name AS ProductName, bu.BusinessUnitId, bu.Name AS BusinessUnitName,
       aa.AssessedAt, aa.Rating, aa.Score, aa.Verified,
       COALESCE(f.Blockers, 0) AS Blockers, COALESCE(f.Rewrites, 0) AS Rewrites, aa.SourceCommit
FROM [${schema}].ApplicationAssessment aa
JOIN [${schema}].Application a ON a.ApplicationId = aa.ApplicationId
LEFT JOIN [${schema}].Product p ON p.ProductId = a.ProductId
LEFT JOIN [${schema}].BusinessUnit bu ON bu.BusinessUnitId = p.BusinessUnitId
OUTER APPLY (SELECT COUNT(DISTINCT CASE WHEN x.Severity = 'blocker' THEN x.RuleId END) AS Blockers,
                    COUNT(DISTINCT CASE WHEN x.Severity = 'rewrite' THEN x.RuleId END) AS Rewrites
             FROM [${schema}].Finding x
             WHERE x.AssessmentId = aa.AssessmentId AND x.Severity IN ('blocker', 'rewrite')) f
WHERE a.Retired = 0
  AND NOT EXISTS (SELECT 1 FROM [${schema}].vDisabledRepositoryUrl h WHERE h.RepositoryUrl = a.RepositoryUrl)
  AND NOT EXISTS (SELECT 1 FROM [${schema}].vDisabledApplication h WHERE h.ApplicationId = a.ApplicationId);
GO
IF NOT EXISTS (SELECT 1 FROM [${schema}].SchemaVersion WHERE Version = 58) INSERT [${schema}].SchemaVersion (Version) VALUES (58);

-- 59: a discovery schedule of its own (the worker queues a discovery run at DiscoveryDays/DiscoveryMinute, as it queues
-- full scans at ScheduleDays/ScheduleMinute): every discovery reads each repository's metadata.json through the
-- provider's API, and the end of the run maps the applications to products (cz.AutoMapProjects). MappingSnapshot: how
-- the applications were mapped at the end of every run (cz.RecordMappingSnapshot), for the Grafana dashboard
-- "Containerizer: application mapping" (vMappingHistory, the usage role).
IF COL_LENGTH(N'[${schema}].OrgScan', N'DiscoveryDays') IS NULL
ALTER TABLE [${schema}].OrgScan ADD DiscoveryDays int NOT NULL CONSTRAINT DF_OrgScan_DiscoveryDays DEFAULT 0,
    DiscoveryMinute int NOT NULL CONSTRAINT DF_OrgScan_DiscoveryMinute DEFAULT 60, NextDiscoveryAt datetime2(0) NULL;
GO
GRANT UPDATE ON [${schema}].OrgScan (NextDiscoveryAt) TO [${schema}_writer];
GO
IF OBJECT_ID(N'[${schema}].MappingSnapshot') IS NULL
CREATE TABLE [${schema}].MappingSnapshot (
    SnapshotId          int IDENTITY PRIMARY KEY,
    At                  datetime2(0) NOT NULL CONSTRAINT DF_MappingSnapshot_At DEFAULT SYSUTCDATETIME(),
    Repositories        int NOT NULL,       -- listed by an organization scan, not removed
    ReposDeclaring      int NOT NULL,       -- of those, with an applicationId in metadata.json
    ReposDeclaringNoApp int NOT NULL,       -- of those, with no application yet (no scan assessed it)
    Applications        int NOT NULL,       -- not retired
    AppsWithId          int NOT NULL,       -- with an external ID: their own, else their repository's metadata.json
    AppsByExternalId    int NOT NULL,       -- in the product whose ExternalId is the application's ID
    AppsByProject       int NOT NULL,       -- in a product chosen automatically otherwise (one per project)
    AppsByHand          int NOT NULL,       -- in a product a person chose
    AppsNoProduct       int NOT NULL,
    IdsWithoutProduct   int NOT NULL        -- distinct application IDs no product has as its ExternalId
);
GO
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'IX_MappingSnapshot_At' AND object_id = OBJECT_ID(N'[${schema}].MappingSnapshot'))
CREATE INDEX IX_MappingSnapshot_At ON [${schema}].MappingSnapshot (At);
GO
CREATE OR ALTER PROCEDURE [${schema}].RecordMappingSnapshot AS
BEGIN
    SET NOCOUNT ON;
    WITH r AS (SELECT DISTINCT r.RepositoryUrl, x.ExternalAppId FROM [${schema}].OrgRepository r
               OUTER APPLY (SELECT TOP (1) y.ExternalAppId FROM [${schema}].OrgRepository y
                            WHERE y.RepositoryUrl = r.RepositoryUrl AND y.RemovedAt IS NULL AND y.ExternalAppId IS NOT NULL
                            ORDER BY y.LastSeenAt DESC, y.RepositoryId) x
               WHERE r.RemovedAt IS NULL AND r.RepositoryUrl IS NOT NULL),
         a AS (SELECT a.ApplicationId, a.ProductId, a.ProductAutoAt, e.Id,
                      CASE WHEN p.ExternalId IS NOT NULL AND p.ExternalId = e.Id THEN 1 ELSE 0 END AS ById
               FROM [${schema}].Application a
               CROSS APPLY (SELECT COALESCE(a.ExternalId, (SELECT TOP (1) y.ExternalAppId FROM [${schema}].OrgRepository y
                                                           WHERE y.RepositoryUrl = a.RepositoryUrl AND y.RemovedAt IS NULL
                                                             AND y.ExternalAppId IS NOT NULL
                                                           ORDER BY y.LastSeenAt DESC, y.RepositoryId)) AS Id) e
               LEFT JOIN [${schema}].Product p ON p.ProductId = a.ProductId
               WHERE a.Retired = 0)
    INSERT [${schema}].MappingSnapshot (Repositories, ReposDeclaring, ReposDeclaringNoApp, Applications, AppsWithId,
        AppsByExternalId, AppsByProject, AppsByHand, AppsNoProduct, IdsWithoutProduct)
    SELECT (SELECT COUNT(*) FROM r),
           (SELECT COUNT(*) FROM r WHERE ExternalAppId IS NOT NULL),
           (SELECT COUNT(*) FROM r WHERE ExternalAppId IS NOT NULL
                AND NOT EXISTS (SELECT 1 FROM [${schema}].Application x WHERE x.RepositoryUrl = r.RepositoryUrl AND x.Retired = 0)),
           (SELECT COUNT(*) FROM a),
           (SELECT COUNT(*) FROM a WHERE Id IS NOT NULL),
           (SELECT COUNT(*) FROM a WHERE ById = 1),
           (SELECT COUNT(*) FROM a WHERE ProductId IS NOT NULL AND ById = 0 AND ProductAutoAt IS NOT NULL),
           (SELECT COUNT(*) FROM a WHERE ProductId IS NOT NULL AND ById = 0 AND ProductAutoAt IS NULL),
           (SELECT COUNT(*) FROM a WHERE ProductId IS NULL),
           (SELECT COUNT(DISTINCT Id) FROM a WHERE Id IS NOT NULL
                AND NOT EXISTS (SELECT 1 FROM [${schema}].Product p WHERE p.ExternalId = a.Id));
END;
GO
CREATE OR ALTER VIEW [${schema}].vMappingHistory AS
SELECT At, CAST(At AS date) AS Day, Repositories, ReposDeclaring, ReposDeclaringNoApp, Applications, AppsWithId,
       AppsByExternalId, AppsByProject, AppsByHand, AppsNoProduct, IdsWithoutProduct
FROM [${schema}].MappingSnapshot;
GO
GRANT EXECUTE ON [${schema}].RecordMappingSnapshot TO [${schema}_writer];
GRANT EXECUTE ON [${schema}].RecordMappingSnapshot TO [${schema}_admin];
GRANT SELECT ON [${schema}].vMappingHistory TO [${schema}_usage];
GRANT SELECT ON [${schema}].vMappingHistory TO [${schema}_reader];
GRANT SELECT ON [${schema}].vMappingHistory TO [${schema}_admin];
GO
IF NOT EXISTS (SELECT 1 FROM [${schema}].MappingSnapshot) EXEC [${schema}].RecordMappingSnapshot;
GO
IF NOT EXISTS (SELECT 1 FROM [${schema}].SchemaVersion WHERE Version = 59) INSERT [${schema}].SchemaVersion (Version) VALUES (59);
GO

-- 60: the inventory (inventory.py): per application, the main binaries of its A-rated builds, the databases its
-- connection strings name and the external services its configuration and code name, with when each was first and
-- last found. sqlstore.store_assessment keeps it (inventory.sync); init_schema fills it once from the latest
-- assessments (inventory.backfill). The results page /inventory reads vInventory.
IF OBJECT_ID(N'[${schema}].InventoryItem') IS NULL
CREATE TABLE [${schema}].InventoryItem (
    ItemId            int IDENTITY(1,1) NOT NULL CONSTRAINT PK_InventoryItem PRIMARY KEY,
    ApplicationId     int            NOT NULL CONSTRAINT FK_InventoryItem_Application REFERENCES [${schema}].Application (ApplicationId),
    Kind              nvarchar(20)   NOT NULL CONSTRAINT CK_InventoryItem_Kind CHECK (Kind IN (N'binary', N'database', N'service')),
    ComponentName     nvarchar(200)  NULL,
    Name              nvarchar(200)  NOT NULL,      -- the binary, the database, the host or service
    Server            nvarchar(200)  NULL,          -- database: its server; NServiceBus: the endpoint
    Port              int            NULL,
    Detail            nvarchar(100)  NULL,          -- binary: the role; database: its type; service: the scheme
    Source            nvarchar(400)  NULL,          -- binary: the target framework; else the setting or file:line
    FirstSeenAt       datetime2(0)   NOT NULL CONSTRAINT DF_InventoryItem_FirstSeenAt DEFAULT SYSUTCDATETIME(),
    LastSeenAt        datetime2(0)   NOT NULL CONSTRAINT DF_InventoryItem_LastSeenAt DEFAULT SYSUTCDATETIME(),
    FirstAssessmentId int            NULL,
    LastAssessmentId  int            NULL,
    RemovedAt         datetime2(0)   NULL           -- the next scan no longer found it
);
GO
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'IX_InventoryItem_App' AND object_id = OBJECT_ID(N'[${schema}].InventoryItem'))
CREATE INDEX IX_InventoryItem_App ON [${schema}].InventoryItem (ApplicationId, Kind);
GO
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'IX_InventoryItem_Name' AND object_id = OBJECT_ID(N'[${schema}].InventoryItem'))
CREATE INDEX IX_InventoryItem_Name ON [${schema}].InventoryItem (Kind, Name);
GO
CREATE OR ALTER VIEW [${schema}].vInventory AS
SELECT i.ItemId, i.ApplicationId, COALESCE(a.DisplayName, a.Name) AS ApplicationName, a.RepositoryUrl, a.SourcePath,
       p.ProductId, p.Name AS ProductName, bu.Name AS BusinessUnitName,
       i.Kind, i.ComponentName, i.Name, i.Server, i.Port, i.Detail, i.Source, i.FirstSeenAt, i.LastSeenAt,
       i.FirstAssessmentId, i.LastAssessmentId, i.RemovedAt
FROM [${schema}].InventoryItem i
JOIN [${schema}].Application a ON a.ApplicationId = i.ApplicationId
LEFT JOIN [${schema}].Product p ON p.ProductId = a.ProductId
LEFT JOIN [${schema}].BusinessUnit bu ON bu.BusinessUnitId = p.BusinessUnitId
WHERE a.Retired = 0
  AND NOT EXISTS (SELECT 1 FROM [${schema}].vDisabledRepositoryUrl h WHERE h.RepositoryUrl = a.RepositoryUrl)
  AND NOT EXISTS (SELECT 1 FROM [${schema}].vDisabledApplication h WHERE h.ApplicationId = a.ApplicationId);
GO
GRANT SELECT, INSERT, UPDATE ON [${schema}].InventoryItem TO [${schema}_writer];
GRANT SELECT ON [${schema}].vInventory TO [${schema}_reader];
GRANT SELECT ON [${schema}].vInventory TO [${schema}_admin];
GRANT SELECT ON [${schema}].vInventory TO [${schema}_writer];
GO
IF NOT EXISTS (SELECT 1 FROM [${schema}].SchemaVersion WHERE Version = 60) INSERT [${schema}].SchemaVersion (Version) VALUES (60);
GO

-- 61: the whole build and run logs of a component whose verification failed (sqlstore.store_verify_logs), per
-- attempt, gzip, secrets masked: ComponentAssessment.VerifyDetail keeps 2000 characters, often not the error. The
-- results page links them for administrators and operators (/admin/verify-log/...), read with the admin login:
-- a log can carry what the build printed, so the reader role has no grant. Only a component's latest scan's are kept.
IF OBJECT_ID(N'[${schema}].ComponentVerifyLog') IS NULL
CREATE TABLE [${schema}].ComponentVerifyLog (
    AssessmentId  int            NOT NULL,
    ComponentId   int            NOT NULL,
    Attempt       tinyint        NOT NULL,
    Stage         nvarchar(10)   NOT NULL CONSTRAINT CK_ComponentVerifyLog_Stage CHECK (Stage IN (N'build', N'run')),
    Chars         int            NOT NULL,          -- of the log as kept (its end, when it was longer)
    Truncated     bit            NOT NULL CONSTRAINT DF_ComponentVerifyLog_Truncated DEFAULT 0,
    LogGz         varbinary(max) NOT NULL,
    CONSTRAINT PK_ComponentVerifyLog PRIMARY KEY (AssessmentId, ComponentId, Attempt, Stage),
    CONSTRAINT FK_ComponentVerifyLog_ComponentAssessment FOREIGN KEY (AssessmentId, ComponentId)
        REFERENCES [${schema}].ComponentAssessment (AssessmentId, ComponentId) ON DELETE CASCADE
);
GO
GRANT SELECT, INSERT, DELETE ON [${schema}].ComponentVerifyLog TO [${schema}_writer];
GRANT SELECT ON [${schema}].ComponentVerifyLog TO [${schema}_admin];
GO
IF NOT EXISTS (SELECT 1 FROM [${schema}].SchemaVersion WHERE Version = 61) INSERT [${schema}].SchemaVersion (Version) VALUES (61);
GO

-- 62: tags of products and business units (tags.py: comma-separated, as Application.Tags), set by people on
-- Admin -> Products / Business units, which filter their lists by them. The change history records them.
IF COL_LENGTH(N'[${schema}].Product', N'Tags') IS NULL
    ALTER TABLE [${schema}].Product ADD Tags nvarchar(800) NULL;
GO
IF COL_LENGTH(N'[${schema}].BusinessUnit', N'Tags') IS NULL
    ALTER TABLE [${schema}].BusinessUnit ADD Tags nvarchar(800) NULL;
GO
-- (with Tags: 62)
CREATE OR ALTER TRIGGER [${schema}].trBusinessUnitAudit ON [${schema}].BusinessUnit
AFTER INSERT, UPDATE, DELETE AS
BEGIN
    SET NOCOUNT ON;
    INSERT [${schema}].AuditLog (ChangedBy, ChangedByName, Via, TableName, RowId, RowName, Action, OldValues, NewValues)
    SELECT w.ChangedBy, w.ChangedByName, w.Via, N'BusinessUnit', COALESCE(i.BusinessUnitId, d.BusinessUnitId),
           COALESCE(i.Name, d.Name),
           CASE WHEN d.BusinessUnitId IS NULL THEN N'insert' WHEN i.BusinessUnitId IS NULL THEN N'delete' ELSE N'update' END,
           CASE WHEN d.BusinessUnitId IS NOT NULL THEN (SELECT d.Name, d.Description, d.Owner, d.Tags FOR JSON PATH, WITHOUT_ARRAY_WRAPPER, INCLUDE_NULL_VALUES) END,
           CASE WHEN i.BusinessUnitId IS NOT NULL THEN (SELECT i.Name, i.Description, i.Owner, i.Tags FOR JSON PATH, WITHOUT_ARRAY_WRAPPER, INCLUDE_NULL_VALUES) END
    FROM inserted i FULL OUTER JOIN deleted d ON d.BusinessUnitId = i.BusinessUnitId
    CROSS JOIN [${schema}].fnAuditWho() w
    WHERE d.BusinessUnitId IS NULL OR i.BusinessUnitId IS NULL
       OR EXISTS (SELECT i.Name, i.Description, i.Owner, i.Tags EXCEPT SELECT d.Name, d.Description, d.Owner, d.Tags);
END;
GO
-- (with Tags: 62)
CREATE OR ALTER TRIGGER [${schema}].trProductAudit ON [${schema}].Product
AFTER INSERT, UPDATE, DELETE AS
BEGIN
    SET NOCOUNT ON;
    INSERT [${schema}].AuditLog (ChangedBy, ChangedByName, Via, TableName, RowId, RowName, Action, OldValues, NewValues)
    SELECT w.ChangedBy, w.ChangedByName, w.Via, N'Product', COALESCE(i.ProductId, d.ProductId), COALESCE(i.Name, d.Name),
           CASE WHEN d.ProductId IS NULL THEN N'insert' WHEN i.ProductId IS NULL THEN N'delete' ELSE N'update' END,
           CASE WHEN d.ProductId IS NOT NULL THEN (SELECT d.Name, d.Description, d.Owner, d.InfoUrl, d.ExternalId, d.Tags,
                (SELECT b.Name FROM [${schema}].BusinessUnit b WHERE b.BusinessUnitId = d.BusinessUnitId) AS BusinessUnit
                FOR JSON PATH, WITHOUT_ARRAY_WRAPPER, INCLUDE_NULL_VALUES) END,
           CASE WHEN i.ProductId IS NOT NULL THEN (SELECT i.Name, i.Description, i.Owner, i.InfoUrl, i.ExternalId, i.Tags,
                (SELECT b.Name FROM [${schema}].BusinessUnit b WHERE b.BusinessUnitId = i.BusinessUnitId) AS BusinessUnit
                FOR JSON PATH, WITHOUT_ARRAY_WRAPPER, INCLUDE_NULL_VALUES) END
    FROM inserted i FULL OUTER JOIN deleted d ON d.ProductId = i.ProductId
    CROSS JOIN [${schema}].fnAuditWho() w
    WHERE d.ProductId IS NULL OR i.ProductId IS NULL
       OR EXISTS (SELECT i.Name, i.Description, i.Owner, i.InfoUrl, i.BusinessUnitId, i.ExternalId, i.Tags
                  EXCEPT SELECT d.Name, d.Description, d.Owner, d.InfoUrl, d.BusinessUnitId, d.ExternalId, d.Tags);
END;
GO
IF NOT EXISTS (SELECT 1 FROM [${schema}].SchemaVersion WHERE Version = 62) INSERT [${schema}].SchemaVersion (Version) VALUES (62);
GO

-- 63: Make it A+ (Application.Telemetry and TelemetryState, above next to the table; telemetry.py). Administrators
-- turn it on and off (and clear the state with it); the queue runner writes the state. The change history records
-- the switch, not the state.
GRANT UPDATE ON [${schema}].Application (Telemetry, TelemetryState) TO [${schema}_admin];
GRANT UPDATE ON [${schema}].Application (TelemetryState) TO [${schema}_writer];
GO
-- (with Telemetry: 63)
CREATE OR ALTER TRIGGER [${schema}].trApplicationAudit ON [${schema}].Application
AFTER INSERT, UPDATE, DELETE AS
BEGIN
    SET NOCOUNT ON;
    INSERT [${schema}].AuditLog (ChangedBy, ChangedByName, Via, TableName, RowId, RowName, Action, OldValues, NewValues)
    SELECT w.ChangedBy, w.ChangedByName, w.Via, N'Application', COALESCE(i.ApplicationId, d.ApplicationId),
           COALESCE(i.DisplayName, i.Name, d.DisplayName, d.Name),
           CASE WHEN d.ApplicationId IS NULL THEN N'insert' WHEN i.ApplicationId IS NULL THEN N'delete' ELSE N'update' END,
           CASE WHEN d.ApplicationId IS NOT NULL THEN (SELECT d.Name, d.DisplayName, d.Description, d.Owner, d.Retired, d.SandboxEnabled,
                d.OutputRepo, d.OutputBranch, d.OutputPath, d.Tags, d.DeployMode, d.SandboxDebug, d.ExternalId, d.Telemetry,
                (SELECT p.Name FROM [${schema}].Product p WHERE p.ProductId = d.ProductId) AS Product
                FOR JSON PATH, WITHOUT_ARRAY_WRAPPER, INCLUDE_NULL_VALUES) END,
           CASE WHEN i.ApplicationId IS NOT NULL THEN (SELECT i.Name, i.DisplayName, i.Description, i.Owner, i.Retired, i.SandboxEnabled,
                i.OutputRepo, i.OutputBranch, i.OutputPath, i.Tags, i.DeployMode, i.SandboxDebug, i.ExternalId, i.Telemetry,
                (SELECT p.Name FROM [${schema}].Product p WHERE p.ProductId = i.ProductId) AS Product
                FOR JSON PATH, WITHOUT_ARRAY_WRAPPER, INCLUDE_NULL_VALUES) END
    FROM inserted i FULL OUTER JOIN deleted d ON d.ApplicationId = i.ApplicationId
    CROSS JOIN [${schema}].fnAuditWho() w
    WHERE d.ApplicationId IS NULL OR i.ApplicationId IS NULL
       OR EXISTS (SELECT i.Name, i.DisplayName, i.Description, i.Owner, i.Retired, i.SandboxEnabled, i.ProductId,
                         i.OutputRepo, i.OutputBranch, i.OutputPath, i.Tags, i.DeployMode, i.SandboxDebug, i.ExternalId, i.Telemetry
                  EXCEPT SELECT d.Name, d.DisplayName, d.Description, d.Owner, d.Retired, d.SandboxEnabled, d.ProductId,
                         d.OutputRepo, d.OutputBranch, d.OutputPath, d.Tags, d.DeployMode, d.SandboxDebug, d.ExternalId, d.Telemetry);
END;
GO
IF NOT EXISTS (SELECT 1 FROM [${schema}].SchemaVersion WHERE Version = 63) INSERT [${schema}].SchemaVersion (Version) VALUES (63);
GO

-- 64: the code browser of a refactoring order (codebrowse.py): the application's files at the assessed commit and
-- with the patch, a zip in parts of 512 KiB. The queue runner writes it and keeps the newest three per
-- application; the admin site reads it. Source code: no audit rows, never in the change history.
IF OBJECT_ID(N'[${schema}].LlmJobSource', N'U') IS NULL
CREATE TABLE [${schema}].LlmJobSource (
    JobId         bigint         NOT NULL,
    Seq           int            NOT NULL,
    ApplicationId int            NULL,
    Data          varbinary(max) NOT NULL,
    CreatedAt     datetime2(0)   NOT NULL CONSTRAINT DF_LlmJobSource_CreatedAt DEFAULT SYSUTCDATETIME(),
    CONSTRAINT PK_LlmJobSource PRIMARY KEY (JobId, Seq)
);
GO
GRANT SELECT, INSERT, DELETE ON [${schema}].LlmJobSource TO [${schema}_writer];
GRANT SELECT ON [${schema}].LlmJobSource TO [${schema}_admin];
GO
IF NOT EXISTS (SELECT 1 FROM [${schema}].SchemaVersion WHERE Version = 64) INSERT [${schema}].SchemaVersion (Version) VALUES (64);
GO

-- 65: suspected Containerizer bugs (bugreports.py): a failed component's case as an administrator flagged it (its
-- facts, every attempt's Dockerfile, command and log, its findings; gzip JSON, copied because the next scan replaces
-- the logs), and the keywords the export replaces. Administrators only; no foreign keys: a report outlives its scan.
IF OBJECT_ID(N'[${schema}].BugReport', N'U') IS NULL
CREATE TABLE [${schema}].BugReport (
    BugId         int IDENTITY(1,1) NOT NULL CONSTRAINT PK_BugReport PRIMARY KEY,
    ApplicationId int            NULL,
    ComponentId   int            NULL,
    AssessmentId  int            NULL,
    App           nvarchar(200)  NOT NULL,
    Component     nvarchar(200)  NOT NULL,
    VerifyStatus  nvarchar(40)   NULL,
    Status        nvarchar(10)   NOT NULL CONSTRAINT DF_BugReport_Status DEFAULT N'open'
                  CONSTRAINT CK_BugReport_Status CHECK (Status IN (N'open', N'resolved', N'closed')),
    Note          nvarchar(1000) NULL,
    Labels        nvarchar(400)  NULL,              -- comma-separated, as the administrators wrote them
    StatusNote    nvarchar(300)  NULL,              -- who or what set the status; NULL: nobody yet (auto_resolve may)
    CreatedBy     nvarchar(200)  NULL,
    CreatedAt     datetime2(0)   NOT NULL CONSTRAINT DF_BugReport_CreatedAt DEFAULT SYSUTCDATETIME(),
    ExportedAt    datetime2(0)   NULL,
    DataGz        varbinary(max) NOT NULL
);
GO
IF OBJECT_ID(N'[${schema}].BugReportSettings', N'U') IS NULL
CREATE TABLE [${schema}].BugReportSettings (
    Id       tinyint       NOT NULL CONSTRAINT PK_BugReportSettings PRIMARY KEY CONSTRAINT CK_BugReportSettings_Id CHECK (Id = 1),
    Keywords nvarchar(max) NULL
);
GO
-- (with 65) the LLM queue's kind `bugtry`: a fix an administrator asked the LLM to try for a report
IF EXISTS (SELECT 1 FROM sys.check_constraints WHERE name = N'CK_LlmJob_Kind'
           AND parent_object_id = OBJECT_ID(N'[${schema}].LlmJob') AND definition NOT LIKE N'%bugtry%')
    ALTER TABLE [${schema}].LlmJob DROP CONSTRAINT CK_LlmJob_Kind;
GO
IF NOT EXISTS (SELECT 1 FROM sys.check_constraints WHERE name = N'CK_LlmJob_Kind'
               AND parent_object_id = OBJECT_ID(N'[${schema}].LlmJob'))
    ALTER TABLE [${schema}].LlmJob ADD CONSTRAINT CK_LlmJob_Kind CHECK (Kind IN (N'review', N'refactor', N'egress', N'link', N'bugtry'));
GO
-- (with 65) system prompts an administrator replaced (llmprompts.py): the scan worker and the queue runner read them
IF OBJECT_ID(N'[${schema}].LlmPrompt', N'U') IS NULL
CREATE TABLE [${schema}].LlmPrompt (
    Name      nvarchar(40)  NOT NULL CONSTRAINT PK_LlmPrompt PRIMARY KEY,
    Text      nvarchar(max) NOT NULL,
    UpdatedBy nvarchar(200) NULL,
    UpdatedAt datetime2(0)  NOT NULL CONSTRAINT DF_LlmPrompt_UpdatedAt DEFAULT SYSUTCDATETIME()
);
GO
GRANT SELECT, INSERT, UPDATE, DELETE ON [${schema}].LlmPrompt TO [${schema}_admin];
GRANT SELECT ON [${schema}].LlmPrompt TO [${schema}_writer];
GRANT SELECT, INSERT, UPDATE, DELETE ON [${schema}].BugReport TO [${schema}_admin];
GRANT SELECT, INSERT, UPDATE ON [${schema}].BugReportSettings TO [${schema}_admin];
GO
IF NOT EXISTS (SELECT 1 FROM [${schema}].SchemaVersion WHERE Version = 65) INSERT [${schema}].SchemaVersion (Version) VALUES (65);
GO

-- 66: system prompts are replaced per bug report try (its payload), not for the whole appliance: 0.54.7's table of
-- replaced prompts goes, with whatever it held (the built-in texts are in use again).
IF OBJECT_ID(N'[${schema}].LlmPrompt', N'U') IS NOT NULL DROP TABLE [${schema}].LlmPrompt;
GO
IF NOT EXISTS (SELECT 1 FROM [${schema}].SchemaVersion WHERE Version = 66) INSERT [${schema}].SchemaVersion (Version) VALUES (66);
GO

-- 67: failure classes (failureclasses.py): what an administrator decided about a class of failed builds and runs
-- (ignored, or watched again, and a note), by the class's key. The failures themselves are read from the latest scans.
IF OBJECT_ID(N'[${schema}].FailureClass', N'U') IS NULL
CREATE TABLE [${schema}].FailureClass (
    ClassKey  nvarchar(200)  NOT NULL CONSTRAINT PK_FailureClass PRIMARY KEY,
    State     nvarchar(10)   NOT NULL CONSTRAINT DF_FailureClass_State DEFAULT N'watched'
              CONSTRAINT CK_FailureClass_State CHECK (State IN (N'watched', N'ignored')),
    Note      nvarchar(1000) NOT NULL CONSTRAINT DF_FailureClass_Note DEFAULT N'',
    UpdatedBy nvarchar(200)  NULL,
    UpdatedAt datetime2(0)   NOT NULL CONSTRAINT DF_FailureClass_UpdatedAt DEFAULT SYSUTCDATETIME()
);
GO
GRANT SELECT, INSERT, UPDATE ON [${schema}].FailureClass TO [${schema}_admin];
GO
IF NOT EXISTS (SELECT 1 FROM [${schema}].SchemaVersion WHERE Version = 67) INSERT [${schema}].SchemaVersion (Version) VALUES (67);
GO

-- 68: OrgRepository.DisabledParts and vDisabledApplication (above, next to SplitPath and vDisabledRepositoryUrl)
GRANT UPDATE ON [${schema}].OrgRepository (DisabledParts) TO [${schema}_admin];
GRANT SELECT ON [${schema}].ComponentAssessment (AssessmentId, ComponentId, Role) TO [${schema}_admin];
GO
IF NOT EXISTS (SELECT 1 FROM [${schema}].SchemaVersion WHERE Version = 68) INSERT [${schema}].SchemaVersion (Version) VALUES (68);
GO
