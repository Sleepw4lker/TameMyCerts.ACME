using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace TameMyCerts.Acme.Persistence.Schema.Migrations
{
    /// <inheritdoc />
    public partial class InitialCreate : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateTable(
                name: "Accounts",
                columns: table => new
                {
                    Id = table.Column<string>(type: "varchar(32)", unicode: false, maxLength: 32, nullable: false, collation: "Latin1_General_100_BIN2"),
                    Thumbprint = table.Column<byte[]>(type: "binary(32)", fixedLength: true, maxLength: 32, nullable: false),
                    PublicKey = table.Column<string>(type: "varchar(8000)", unicode: false, maxLength: 8000, nullable: false, collation: "Latin1_General_100_BIN2"),
                    Status = table.Column<string>(type: "varchar(16)", unicode: false, maxLength: 16, nullable: false, collation: "Latin1_General_100_BIN2"),
                    TermsOfServiceAgreed = table.Column<bool>(type: "bit", nullable: false),
                    CreatedAtUtc = table.Column<DateTime>(type: "datetime2", nullable: false),
                    LastSeenAtUtc = table.Column<DateTime>(type: "datetime2", nullable: false),
                    Version = table.Column<Guid>(type: "uniqueidentifier", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_Accounts", x => x.Id);
                });

            migrationBuilder.CreateTable(
                name: "ChainCertificates",
                columns: table => new
                {
                    Thumbprint = table.Column<byte[]>(type: "binary(32)", fixedLength: true, maxLength: 32, nullable: false),
                    Certificate = table.Column<byte[]>(type: "varbinary(max)", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_ChainCertificates", x => x.Thumbprint);
                });

            migrationBuilder.CreateTable(
                name: "IssuanceRecords",
                columns: table => new
                {
                    Id = table.Column<string>(type: "varchar(32)", unicode: false, maxLength: 32, nullable: false, collation: "Latin1_General_100_BIN2"),
                    OrderId = table.Column<string>(type: "varchar(32)", unicode: false, maxLength: 32, nullable: false, collation: "Latin1_General_100_BIN2"),
                    AccountId = table.Column<string>(type: "varchar(32)", unicode: false, maxLength: 32, nullable: false, collation: "Latin1_General_100_BIN2"),
                    Identifiers = table.Column<string>(type: "varchar(max)", unicode: false, nullable: false, collation: "Latin1_General_100_BIN2"),
                    IdentifierSetHash = table.Column<byte[]>(type: "binary(32)", fixedLength: true, maxLength: 32, nullable: false),
                    CertificationAuthorityName = table.Column<string>(type: "nvarchar(64)", maxLength: 64, nullable: false),
                    CertificateTemplateName = table.Column<string>(type: "nvarchar(64)", maxLength: 64, nullable: false),
                    CertificateTemplateOid = table.Column<string>(type: "varchar(128)", unicode: false, maxLength: 128, nullable: false, collation: "Latin1_General_100_BIN2"),
                    TemplateRevision = table.Column<int>(type: "int", nullable: false),
                    KeyAlgorithmOid = table.Column<string>(type: "varchar(64)", unicode: false, maxLength: 64, nullable: false, collation: "Latin1_General_100_BIN2"),
                    RsaKeySize = table.Column<int>(type: "int", nullable: false),
                    RequestedExtendedKeyUsages = table.Column<string>(type: "varchar(max)", unicode: false, nullable: false, collation: "Latin1_General_100_BIN2"),
                    ProfileNamed = table.Column<bool>(type: "bit", nullable: false),
                    TemplateOverlapPeriod = table.Column<long>(type: "bigint", nullable: false),
                    RenewalWindowOpensAtUtc = table.Column<DateTime>(type: "datetime2", nullable: false),
                    ConfigurationString = table.Column<string>(type: "nvarchar(320)", maxLength: 320, nullable: false),
                    RequestId = table.Column<int>(type: "int", nullable: false),
                    SerialNumber = table.Column<string>(type: "varchar(40)", unicode: false, maxLength: 40, nullable: false, collation: "Latin1_General_100_BIN2"),
                    IssuerKeyIdentifier = table.Column<byte[]>(type: "varbinary(64)", maxLength: 64, nullable: true),
                    CertificateThumbprint = table.Column<byte[]>(type: "binary(32)", fixedLength: true, maxLength: 32, nullable: false),
                    CsrHash = table.Column<byte[]>(type: "binary(32)", fixedLength: true, maxLength: 32, nullable: false),
                    IssuedAtUtc = table.Column<DateTime>(type: "datetime2", nullable: false),
                    NotAfterUtc = table.Column<DateTime>(type: "datetime2", nullable: false),
                    RevokedAtUtc = table.Column<DateTime>(type: "datetime2", nullable: true),
                    RevocationReason = table.Column<int>(type: "int", nullable: true),
                    ReplacedAtUtc = table.Column<DateTime>(type: "datetime2", nullable: true),
                    RenewalExemptionGrantedAtUtc = table.Column<DateTime>(type: "datetime2", nullable: true),
                    RenewalAdvisedAtUtc = table.Column<DateTime>(type: "datetime2", nullable: true),
                    RenewalNotice = table.Column<string>(type: "varchar(16)", unicode: false, maxLength: 16, nullable: false, collation: "Latin1_General_100_BIN2"),
                    RenewalNoticeMovedBy = table.Column<string>(type: "varchar(64)", unicode: false, maxLength: 64, nullable: true, collation: "Latin1_General_100_BIN2")
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_IssuanceRecords", x => x.Id)
                        .Annotation("SqlServer:Clustered", false);
                });

            migrationBuilder.CreateTable(
                name: "Nonces",
                columns: table => new
                {
                    Value = table.Column<string>(type: "varchar(32)", unicode: false, maxLength: 32, nullable: false, collation: "Latin1_General_100_BIN2"),
                    ExpiresAtUtc = table.Column<DateTime>(type: "datetime2", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_Nonces", x => x.Value)
                        .Annotation("SqlServer:Clustered", false);
                });

            migrationBuilder.CreateTable(
                name: "Orders",
                columns: table => new
                {
                    Id = table.Column<string>(type: "varchar(32)", unicode: false, maxLength: 32, nullable: false, collation: "Latin1_General_100_BIN2"),
                    AccountId = table.Column<string>(type: "varchar(32)", unicode: false, maxLength: 32, nullable: false, collation: "Latin1_General_100_BIN2"),
                    IdentifierSetHash = table.Column<byte[]>(type: "binary(32)", fixedLength: true, maxLength: 32, nullable: false),
                    CertificateTemplateName = table.Column<string>(type: "nvarchar(64)", maxLength: 64, nullable: true),
                    CertificateTemplateOid = table.Column<string>(type: "varchar(128)", unicode: false, maxLength: 128, nullable: true, collation: "Latin1_General_100_BIN2"),
                    ProfileNamed = table.Column<bool>(type: "bit", nullable: false),
                    CertificationAuthorityName = table.Column<string>(type: "nvarchar(64)", maxLength: 64, nullable: true),
                    Status = table.Column<string>(type: "varchar(16)", unicode: false, maxLength: 16, nullable: false, collation: "Latin1_General_100_BIN2"),
                    CreatedAtUtc = table.Column<DateTime>(type: "datetime2", nullable: false),
                    ExpiresAtUtc = table.Column<DateTime>(type: "datetime2", nullable: false),
                    CsrHash = table.Column<byte[]>(type: "binary(32)", fixedLength: true, maxLength: 32, nullable: true),
                    SubmittedAtUtc = table.Column<DateTime>(type: "datetime2", nullable: true),
                    CertificateId = table.Column<string>(type: "varchar(32)", unicode: false, maxLength: 32, nullable: true, collation: "Latin1_General_100_BIN2"),
                    Replaces = table.Column<string>(type: "varchar(128)", unicode: false, maxLength: 128, nullable: true, collation: "Latin1_General_100_BIN2"),
                    FailedAtUtc = table.Column<DateTime>(type: "datetime2", nullable: true),
                    ErrorType = table.Column<string>(type: "varchar(128)", unicode: false, maxLength: 128, nullable: true, collation: "Latin1_General_100_BIN2"),
                    ErrorDetail = table.Column<string>(type: "nvarchar(1024)", maxLength: 1024, nullable: true),
                    Version = table.Column<Guid>(type: "uniqueidentifier", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_Orders", x => x.Id)
                        .Annotation("SqlServer:Clustered", false);
                });

            migrationBuilder.CreateTable(
                name: "ServedCertificateTemplates",
                columns: table => new
                {
                    CertificationAuthorityName = table.Column<string>(type: "nvarchar(64)", maxLength: 64, nullable: false),
                    CertificateTemplateOid = table.Column<string>(type: "varchar(128)", unicode: false, maxLength: 128, nullable: false, collation: "Latin1_General_100_BIN2")
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_ServedCertificateTemplates", x => new { x.CertificationAuthorityName, x.CertificateTemplateOid });
                });

            migrationBuilder.CreateTable(
                name: "AccountKeyHistory",
                columns: table => new
                {
                    Id = table.Column<long>(type: "bigint", nullable: false)
                        .Annotation("SqlServer:Identity", "1, 1"),
                    AccountId = table.Column<string>(type: "varchar(32)", unicode: false, maxLength: 32, nullable: false, collation: "Latin1_General_100_BIN2"),
                    Thumbprint = table.Column<byte[]>(type: "binary(32)", fixedLength: true, maxLength: 32, nullable: false),
                    EffectiveAtUtc = table.Column<DateTime>(type: "datetime2", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_AccountKeyHistory", x => x.Id);
                    table.ForeignKey(
                        name: "FK_AccountKeyHistory_Accounts_AccountId",
                        column: x => x.AccountId,
                        principalTable: "Accounts",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateTable(
                name: "Authorizations",
                columns: table => new
                {
                    Id = table.Column<string>(type: "varchar(32)", unicode: false, maxLength: 32, nullable: false, collation: "Latin1_General_100_BIN2"),
                    AccountId = table.Column<string>(type: "varchar(32)", unicode: false, maxLength: 32, nullable: false, collation: "Latin1_General_100_BIN2"),
                    IdentifierType = table.Column<string>(type: "varchar(8)", unicode: false, maxLength: 8, nullable: false, collation: "Latin1_General_100_BIN2"),
                    IdentifierValue = table.Column<string>(type: "varchar(253)", unicode: false, maxLength: 253, nullable: false, collation: "Latin1_General_100_BIN2"),
                    Status = table.Column<string>(type: "varchar(16)", unicode: false, maxLength: 16, nullable: false, collation: "Latin1_General_100_BIN2"),
                    CreatedAtUtc = table.Column<DateTime>(type: "datetime2", nullable: false),
                    ExpiresAtUtc = table.Column<DateTime>(type: "datetime2", nullable: false),
                    Version = table.Column<Guid>(type: "uniqueidentifier", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_Authorizations", x => x.Id)
                        .Annotation("SqlServer:Clustered", false);
                    table.ForeignKey(
                        name: "FK_Authorizations_Accounts_AccountId",
                        column: x => x.AccountId,
                        principalTable: "Accounts",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateTable(
                name: "CachedChains",
                columns: table => new
                {
                    IssuanceRecordId = table.Column<string>(type: "varchar(32)", unicode: false, maxLength: 32, nullable: false, collation: "Latin1_General_100_BIN2"),
                    Certificate = table.Column<byte[]>(type: "varbinary(max)", nullable: false),
                    ChainCertificateThumbprints = table.Column<byte[]>(type: "varbinary(max)", nullable: false),
                    CachedUntilUtc = table.Column<DateTime>(type: "datetime2", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_CachedChains", x => x.IssuanceRecordId)
                        .Annotation("SqlServer:Clustered", false);
                    table.ForeignKey(
                        name: "FK_CachedChains_IssuanceRecords_IssuanceRecordId",
                        column: x => x.IssuanceRecordId,
                        principalTable: "IssuanceRecords",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateTable(
                name: "Challenges",
                columns: table => new
                {
                    Id = table.Column<string>(type: "varchar(32)", unicode: false, maxLength: 32, nullable: false, collation: "Latin1_General_100_BIN2"),
                    AuthorizationId = table.Column<string>(type: "varchar(32)", unicode: false, maxLength: 32, nullable: false, collation: "Latin1_General_100_BIN2"),
                    Type = table.Column<string>(type: "varchar(16)", unicode: false, maxLength: 16, nullable: false, collation: "Latin1_General_100_BIN2"),
                    Token = table.Column<string>(type: "varchar(64)", unicode: false, maxLength: 64, nullable: false, collation: "Latin1_General_100_BIN2"),
                    CreatedAtUtc = table.Column<DateTime>(type: "datetime2", nullable: false),
                    Status = table.Column<string>(type: "varchar(16)", unicode: false, maxLength: 16, nullable: false, collation: "Latin1_General_100_BIN2"),
                    ValidatedAtUtc = table.Column<DateTime>(type: "datetime2", nullable: true),
                    FailedAttempts = table.Column<int>(type: "int", nullable: false),
                    NextAttemptAtUtc = table.Column<DateTime>(type: "datetime2", nullable: true),
                    ErrorType = table.Column<string>(type: "varchar(128)", unicode: false, maxLength: 128, nullable: true, collation: "Latin1_General_100_BIN2"),
                    ErrorDetail = table.Column<string>(type: "nvarchar(1024)", maxLength: 1024, nullable: true),
                    Version = table.Column<Guid>(type: "uniqueidentifier", nullable: false),
                    ClaimedUntilUtc = table.Column<DateTime>(type: "datetime2", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_Challenges", x => x.Id)
                        .Annotation("SqlServer:Clustered", false);
                    table.ForeignKey(
                        name: "FK_Challenges_Authorizations_AuthorizationId",
                        column: x => x.AuthorizationId,
                        principalTable: "Authorizations",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateTable(
                name: "OrderAuthorizations",
                columns: table => new
                {
                    AuthorizationsId = table.Column<string>(type: "varchar(32)", unicode: false, maxLength: 32, nullable: false, collation: "Latin1_General_100_BIN2"),
                    OrderId = table.Column<string>(type: "varchar(32)", unicode: false, maxLength: 32, nullable: false, collation: "Latin1_General_100_BIN2")
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_OrderAuthorizations", x => new { x.AuthorizationsId, x.OrderId });
                    table.ForeignKey(
                        name: "FK_OrderAuthorizations_Authorizations_AuthorizationsId",
                        column: x => x.AuthorizationsId,
                        principalTable: "Authorizations",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Cascade);
                    table.ForeignKey(
                        name: "FK_OrderAuthorizations_Orders_OrderId",
                        column: x => x.OrderId,
                        principalTable: "Orders",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateIndex(
                name: "IX_AccountKeyHistory_AccountId_EffectiveAtUtc",
                table: "AccountKeyHistory",
                columns: new[] { "AccountId", "EffectiveAtUtc" });

            migrationBuilder.CreateIndex(
                name: "IX_Accounts_LastSeenAtUtc",
                table: "Accounts",
                column: "LastSeenAtUtc");

            migrationBuilder.CreateIndex(
                name: "IX_Accounts_Thumbprint",
                table: "Accounts",
                column: "Thumbprint",
                unique: true);

            migrationBuilder.CreateIndex(
                name: "IX_Authorizations_AccountId_IdentifierValue_IdentifierType_Status_ExpiresAtUtc",
                table: "Authorizations",
                columns: new[] { "AccountId", "IdentifierValue", "IdentifierType", "Status", "ExpiresAtUtc" })
                .Annotation("SqlServer:Include", new[] { "Id", "Version" });

            migrationBuilder.CreateIndex(
                name: "IX_Authorizations_CreatedAtUtc",
                table: "Authorizations",
                column: "CreatedAtUtc")
                .Annotation("SqlServer:Clustered", true);

            migrationBuilder.CreateIndex(
                name: "IX_Authorizations_ExpiresAtUtc",
                table: "Authorizations",
                column: "ExpiresAtUtc");

            migrationBuilder.CreateIndex(
                name: "IX_CachedChains_CachedUntilUtc",
                table: "CachedChains",
                column: "CachedUntilUtc")
                .Annotation("SqlServer:Clustered", true);

            migrationBuilder.CreateIndex(
                name: "IX_Challenges_AuthorizationId",
                table: "Challenges",
                column: "AuthorizationId");

            migrationBuilder.CreateIndex(
                name: "IX_Challenges_CreatedAtUtc",
                table: "Challenges",
                column: "CreatedAtUtc")
                .Annotation("SqlServer:Clustered", true);

            migrationBuilder.CreateIndex(
                name: "IX_Challenges_Status_NextAttemptAtUtc_AuthorizationId_ClaimedUntilUtc",
                table: "Challenges",
                columns: new[] { "Status", "NextAttemptAtUtc", "AuthorizationId", "ClaimedUntilUtc" });

            migrationBuilder.CreateIndex(
                name: "IX_IssuanceRecords_AccountId",
                table: "IssuanceRecords",
                column: "AccountId");

            migrationBuilder.CreateIndex(
                name: "IX_IssuanceRecords_CertificateThumbprint",
                table: "IssuanceRecords",
                column: "CertificateThumbprint",
                unique: true);

            migrationBuilder.CreateIndex(
                name: "IX_IssuanceRecords_IdentifierSetHash_IssuedAtUtc",
                table: "IssuanceRecords",
                columns: new[] { "IdentifierSetHash", "IssuedAtUtc" })
                .Annotation("SqlServer:Include", new[] { "RevokedAtUtc" });

            migrationBuilder.CreateIndex(
                name: "IX_IssuanceRecords_IssuedAtUtc",
                table: "IssuanceRecords",
                column: "IssuedAtUtc")
                .Annotation("SqlServer:Clustered", true);

            migrationBuilder.CreateIndex(
                name: "IX_IssuanceRecords_IssuerKeyIdentifier_SerialNumber",
                table: "IssuanceRecords",
                columns: new[] { "IssuerKeyIdentifier", "SerialNumber" });

            migrationBuilder.CreateIndex(
                name: "IX_IssuanceRecords_NotAfterUtc",
                table: "IssuanceRecords",
                column: "NotAfterUtc");

            migrationBuilder.CreateIndex(
                name: "IX_IssuanceRecords_RenewalNotice_RenewalWindowOpensAtUtc",
                table: "IssuanceRecords",
                columns: new[] { "RenewalNotice", "RenewalWindowOpensAtUtc" })
                .Annotation("SqlServer:Include", new[] { "IdentifierSetHash", "RevokedAtUtc" });

            migrationBuilder.CreateIndex(
                name: "IX_Nonces_ExpiresAtUtc",
                table: "Nonces",
                column: "ExpiresAtUtc")
                .Annotation("SqlServer:Clustered", true);

            migrationBuilder.CreateIndex(
                name: "IX_OrderAuthorizations_OrderId",
                table: "OrderAuthorizations",
                column: "OrderId");

            migrationBuilder.CreateIndex(
                name: "IX_Orders_AccountId_CreatedAtUtc_Id",
                table: "Orders",
                columns: new[] { "AccountId", "CreatedAtUtc", "Id" })
                .Annotation("SqlServer:Include", new[] { "Status", "ExpiresAtUtc" });

            migrationBuilder.CreateIndex(
                name: "IX_Orders_AccountId_IdentifierSetHash",
                table: "Orders",
                columns: new[] { "AccountId", "IdentifierSetHash" });

            migrationBuilder.CreateIndex(
                name: "IX_Orders_CreatedAtUtc",
                table: "Orders",
                column: "CreatedAtUtc")
                .Annotation("SqlServer:Clustered", true);

            migrationBuilder.CreateIndex(
                name: "IX_Orders_ExpiresAtUtc",
                table: "Orders",
                column: "ExpiresAtUtc");

            migrationBuilder.CreateIndex(
                name: "IX_Orders_FailedAtUtc",
                table: "Orders",
                column: "FailedAtUtc");

            migrationBuilder.CreateIndex(
                name: "IX_Orders_Replaces",
                table: "Orders",
                column: "Replaces");

            migrationBuilder.CreateIndex(
                name: "IX_Orders_Status_SubmittedAtUtc",
                table: "Orders",
                columns: new[] { "Status", "SubmittedAtUtc" });
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "AccountKeyHistory");

            migrationBuilder.DropTable(
                name: "CachedChains");

            migrationBuilder.DropTable(
                name: "ChainCertificates");

            migrationBuilder.DropTable(
                name: "Challenges");

            migrationBuilder.DropTable(
                name: "Nonces");

            migrationBuilder.DropTable(
                name: "OrderAuthorizations");

            migrationBuilder.DropTable(
                name: "ServedCertificateTemplates");

            migrationBuilder.DropTable(
                name: "IssuanceRecords");

            migrationBuilder.DropTable(
                name: "Authorizations");

            migrationBuilder.DropTable(
                name: "Orders");

            migrationBuilder.DropTable(
                name: "Accounts");
        }
    }
}
