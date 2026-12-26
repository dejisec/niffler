//! The detection corpus: real-format files with the exact findings full routing must give.
//! `tests/rules.rs` checks it in memory, `examples/write_detection_corpus.rs` writes it for the
//! Docker lab and `tests/live/corpus.rs` scans it there.
//!
//! Secret-shaped values are assembled at run time from fragments, so no repository scanner
//! flags this file; vendor checksums are not valid.

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::Path;

use niffler::classifier::{ContentView, DirSubject, FileSubject, Plan, RuleHit, RuleMask, RuleSet};
use niffler::core::{FileStat, Triage};

/// Where the lab writes the corpus (`lab/runner/test.sh`): `ROOT_SQUASH`, so a root-only file
/// is unreadable to the scanner. Expectations are exact for files below this root.
pub const LAB_ROOT: &str = "/srv/nfs/rootsquash/corpus";
/// The scanner's default read cap (`scanner.max_scan_size`).
pub const READ_CAP: u64 = niffler::config::defaults::MAX_SCAN_SIZE;
/// Written last by the lab writer; a second runner finds it and leaves the tree alone.
pub const MARKER: &str = ".corpus-complete";

const BLACK: Triage = Triage::Black;
const RED: Triage = Triage::Red;
const YELLOW: Triage = Triage::Yellow;
const GREEN: Triage = Triage::Green;

pub type Expect = &'static [(&'static str, Triage)];

#[derive(Debug, Clone)]
pub enum Body {
    Text(String),
    /// Written with a BOM.
    Utf16Le(String),
    Bytes(Vec<u8>),
    /// Padded past [`READ_CAP`], so only a prefix is read.
    Truncated(String),
    /// Written root-only (0600, uid 0): never read, the IfUnscanned baselines stay.
    Unreadable(String),
}

impl Body {
    #[must_use]
    pub fn bytes(&self) -> Vec<u8> {
        match self {
            Self::Text(s) | Self::Unreadable(s) => s.clone().into_bytes(),
            Self::Utf16Le(s) => {
                let mut out = vec![0xFF, 0xFE];
                out.extend(s.encode_utf16().flat_map(u16::to_le_bytes));
                out
            }
            Self::Bytes(b) => b.clone(),
            Self::Truncated(s) => {
                let mut out = s.clone().into_bytes();
                let total = usize::try_from(READ_CAP).expect("cap fits usize") + 4096;
                out.resize(total.max(out.len() + 1), b'\n');
                out
            }
        }
    }

    #[must_use]
    pub const fn is_read(&self) -> bool {
        !matches!(self, Self::Unreadable(_))
    }

    #[must_use]
    pub const fn is_complete(&self) -> bool {
        matches!(self, Self::Text(_) | Self::Utf16Le(_) | Self::Bytes(_))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExpectPlan {
    Read,
    NameOnly,
    Discard(&'static str),
    /// A directory above the file is pruned by this rule.
    Pruned(&'static str),
}

impl ExpectPlan {
    #[must_use]
    pub fn label(self) -> String {
        match self {
            Self::Read => "read".into(),
            Self::NameOnly => "name-only".into(),
            Self::Discard(rule) => format!("discard:{rule}"),
            Self::Pruned(rule) => format!("pruned:{rule}"),
        }
    }
}

#[derive(Debug, Clone)]
pub struct Case {
    /// Relative to the corpus root.
    pub path: &'static str,
    pub mode: u32,
    pub uid: u32,
    pub body: Body,
    pub expect: Expect,
    pub expect_plan: ExpectPlan,
}

impl Case {
    #[must_use]
    pub fn meta(&self, size: u64) -> FileStat {
        FileStat {
            size,
            mode: self.mode,
            uid: self.uid,
            gid: self.uid,
            mtime: None,
        }
    }

    fn mode(mut self, mode: u32) -> Self {
        self.mode = mode;
        self
    }

    /// Readable through root_squash only by the scanner's retry as the file owner.
    fn owned(mut self, uid: u32, mode: u32) -> Self {
        self.uid = uid;
        self.mode = mode;
        self
    }

    fn plan(mut self, plan: ExpectPlan) -> Self {
        self.expect_plan = plan;
        self
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    Export,
    Dir,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScopeExpect {
    Hits(Expect),
    Discard(&'static str),
}

/// An export or directory path (absolute, server root `/`) and its verdict. Root-anchored
/// directory rules are tested here, since the corpus itself sits below [`LAB_ROOT`].
#[derive(Debug, Clone, Copy)]
pub struct ScopeCase {
    pub scope: Scope,
    pub path: &'static str,
    pub expect: ScopeExpect,
}

fn text(path: &'static str, body: impl Into<String>, expect: Expect) -> Case {
    Case {
        path,
        mode: 0o644,
        uid: 0,
        body: Body::Text(body.into()),
        expect,
        expect_plan: ExpectPlan::Read,
    }
}

fn utf16(path: &'static str, body: impl Into<String>, expect: Expect) -> Case {
    Case {
        body: Body::Utf16Le(body.into()),
        ..text(path, "", expect)
    }
}

fn binary(path: &'static str, body: Vec<u8>, expect: Expect) -> Case {
    Case {
        body: Body::Bytes(body),
        ..text(path, "", expect)
    }
}

fn truncated(path: &'static str, body: impl Into<String>, expect: Expect) -> Case {
    Case {
        body: Body::Truncated(body.into()),
        ..text(path, "", expect)
    }
}

fn unreadable(path: &'static str, body: impl Into<String>, expect: Expect) -> Case {
    Case {
        mode: 0o600,
        body: Body::Unreadable(body.into()),
        ..text(path, "", expect)
    }
}

fn discarded(path: &'static str, rule: &'static str, body: impl Into<String>) -> Case {
    Case {
        expect_plan: ExpectPlan::Discard(rule),
        ..text(path, body, &[])
    }
}

fn pruned(path: &'static str, rule: &'static str, body: impl Into<String>) -> Case {
    Case {
        expect_plan: ExpectPlan::Pruned(rule),
        ..text(path, body, &[])
    }
}

fn cycle(alphabet: &str, n: usize) -> String {
    alphabet.chars().cycle().take(n).collect()
}

pub fn alnum(n: usize) -> String {
    cycle("aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1yZ", n)
}

pub fn hex(n: usize) -> String {
    cycle("3f9a0c7e1b5d82f4", n)
}

pub fn upper(n: usize) -> String {
    cycle("Q3EGRTB2H7K5LM4N", n)
}

pub fn b64(n: usize) -> String {
    cycle("Mz9qT2xVb8Lw+Kd4Hn/Rp6Ys1Ge7Jc0Fa", n)
}

pub fn uuid() -> String {
    format!("{}-{}-{}-{}-{}", hex(8), hex(4), hex(4), hex(4), hex(12))
}

pub fn aws_key_id() -> String {
    ["AK", "IA", &upper(16)].concat()
}

pub fn github_token() -> String {
    ["gh", "p_", &alnum(36)].concat()
}

pub fn npm_token() -> String {
    ["np", "m_", &alnum(36)].concat()
}

/// A PEM block; the label is assembled so the source holds no key header.
pub fn pem(kind: &str, lines: usize) -> String {
    let label = match kind {
        "CERTIFICATE" => "CERTIFICATE".to_owned(),
        other => [other, "PRIV", "ATE KEY"].concat(),
    };
    let body: Vec<String> = (0..lines)
        .map(|i| b64(64 + i % 3)[i % 3..].to_owned())
        .collect();
    format!(
        "-----BEGIN {label}-----\n{}\n-----END {label}-----\n",
        body.join("\n")
    )
}

/// Deterministic binary content: `magic`, then `len` bytes with a NUL every third byte.
fn noise(magic: &[u8], len: usize) -> Vec<u8> {
    let mut out = magic.to_vec();
    let mut x: u32 = 0x9E37_79B9;
    for i in 0..len {
        x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        out.push(if i % 3 == 0 { 0 } else { (x >> 24) as u8 });
    }
    out
}

pub fn jwt() -> String {
    [
        "ey",
        "JhbGciOiJSUzI1NiIsImtpZCI6Im",
        &alnum(12),
        ".ey",
        "Jpc3MiOiJodHRwczovL2F1dGguaW50ZXJuYWwiLCJzdWIiOiJzdmMt",
        &alnum(20),
        ".",
        &alnum(43),
    ]
    .concat()
}

/// The jwt.io sample token, which `JwtTokens` excludes.
pub fn jwt_io_sample() -> String {
    [
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
        ".eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ",
        ".SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
    ]
    .concat()
}

pub fn wireguard_key() -> String {
    format!("{}A=", b64(42).replace('+', "x").replace('/', "y"))
}

pub fn yescrypt() -> String {
    format!("$y$j9T${}${}", alnum(22), alnum(43))
}

pub fn bcrypt() -> String {
    format!("$2y$10${}", alnum(53))
}

#[must_use]
#[allow(clippy::too_many_lines, reason = "one table of cases")]
pub fn cases() -> Vec<Case> {
    let aws_secret = alnum(40);
    vec![
        // credential homes
        text(
            "home/alice/.ssh/id_rsa",
            pem("OPENSSH ", 12),
            &[("SshPrivateKeys", BLACK), ("CryptoPrivateKeys", BLACK)],
        )
        .owned(1000, 0o600),
        text(
            "home/alice/.ssh/id_rsa.pub",
            format!("ssh-rsa {} alice@workstation\n", b64(372)),
            &[],
        ),
        text(
            "home/alice/.ssh/known_hosts",
            format!("git.internal ssh-ed25519 {}\n", b64(68)),
            &[("SshInfoFiles", YELLOW)],
        ),
        text(
            "home/alice/.ssh/config",
            "Host build-*\n    User ci\n    StrictHostKeyChecking no\n    UserKnownHostsFile /dev/null\n",
            &[("LinuxMisconfigurations", YELLOW)],
        ),
        text(
            "etc/ssh/ssh_config",
            "Host *\n    StrictHostKeyChecking accept-new\n    HashKnownHosts yes\n",
            &[("SshInfoFiles", YELLOW)],
        ),
        text(
            "home/alice/.aws/credentials",
            format!(
                "[default]\naws_access_key_id = {}\naws_secret_access_key = {aws_secret}\n",
                aws_key_id()
            ),
            &[
                ("CloudCredentialPaths", BLACK),
                ("CloudKeyPatterns", RED),
                ("CredentialPatterns", RED),
            ],
        ),
        text(
            "home/alice/.aws/config",
            format!(
                "[profile deploy]\nregion = eu-west-1\naws_access_key_id = {}\noutput = json\n",
                aws_key_id()
            ),
            &[("CloudKeyPatterns", RED)],
        ),
        unreadable(
            "home/bob/.azure/azureProfile.json",
            format!(
                r#"{{"subscriptions": [{{"id": "{}", "isDefault": true}}]}}"#,
                uuid()
            ),
            &[("CloudConfigPaths", YELLOW)],
        ),
        text(
            "home/alice/.config/gcloud/application_default_credentials.json",
            format!(
                "{{\n  \"client_id\": \"{}.apps.googleusercontent.com\",\n  \"client_secret\": \"{}\",\n  \"refresh_token\": \"1//{}\",\n  \"type\": \"authorized_user\"\n}}\n",
                hex(12),
                ["GOC", "SPX-", &alnum(28)].concat(),
                alnum(60)
            ),
            &[
                ("CloudCredentialPaths", BLACK),
                ("CloudKeyPatterns", RED),
                ("CredentialPatterns", RED),
            ],
        ),
        text(
            "srv/keys/sa-prod.json",
            format!(
                "{{\n  \"type\": \"service_account\",\n  \"project_id\": \"prod-4471\",\n  \"private_key_id\": \"{}\",\n  \"private_key\": \"{}\",\n  \"client_email\": \"deploy@prod-4471.iam.gserviceaccount.com\"\n}}\n",
                hex(40),
                pem("", 4).replace('\n', "\\n")
            ),
            &[
                ("CloudKeyPatterns", RED),
                ("CryptoPrivateKeys", BLACK),
                ("GcpServiceAccountStructure", YELLOW),
            ],
        ),
        text(
            "home/alice/.kube/config",
            format!(
                "apiVersion: v1\nkind: Config\nclusters:\n- cluster:\n    certificate-authority-data: {}\n    server: https://k8s.internal:6443\n  name: prod\nusers:\n- name: admin\n  user:\n    client-certificate-data: {}\n    client-key-data: {}\n",
                b64(88),
                b64(88),
                b64(120)
            ),
            &[("KubeconfigCredentials", BLACK)],
        ),
        unreadable(
            "etc/kubernetes/admin.conf",
            format!(
                "users:\n- name: kubernetes-admin\n  user:\n    client-key-data: {}\n",
                b64(120)
            ),
            &[("KubernetesConfigs", RED)],
        ),
        text(
            "home/alice/.docker/config.json",
            format!(
                "{{\n  \"auths\": {{\n    \"registry.internal:5000\": {{ \"auth\": \"{}\" }}\n  }}\n}}\n",
                b64(32)
            ),
            &[("DockerConfigPaths", BLACK)],
        ),
        text(
            "home/alice/.vault-token",
            ["hv", "s.", &alnum(90)].concat(),
            &[("VaultTokenFiles", BLACK), ("TokenPatterns", RED)],
        ),
        text(
            "home/alice/.consul-token",
            format!("{}\n", uuid()),
            &[("ConsulTokenFiles", BLACK)],
        ),
        binary(
            "home/alice/.gnupg/secring.gpg",
            noise(b"\x95\x01\xd8\x04", 600),
            &[("GnupgPrivateKeyrings", BLACK)],
        ),
        text(
            "home/alice/.bash_history",
            format!(
                "cd /srv/app\nmysql -u root -p{} prod_db\nsshpass -p '{}' ssh ops@10.0.4.2\nexit\n",
                alnum(14),
                alnum(12)
            ),
            &[("HistoryFiles", RED), ("CredentialPatterns", RED)],
        ),
        text(
            "home/alice/.git-credentials",
            format!("https://alice:{}@github.com\n", github_token()),
            &[
                ("DiagnosticSecretFiles", RED),
                ("ConnectionStrings", RED),
                ("TokenPatterns", RED),
            ],
        ),
        text(
            "home/alice/.pgpass",
            format!("db.internal:5432:*:app:{}\n", alnum(18)),
            &[("DiagnosticSecretFiles", RED)],
        ),
        text(
            "home/alice/.npmrc",
            format!(
                "registry=https://registry.npmjs.org/\n//registry.npmjs.org/:_authToken={}\n",
                npm_token()
            ),
            &[("CredentialPatterns", RED), ("TokenPatterns", RED)],
        ),
        text(
            "home/alice/project/.yarnrc.yml",
            format!(
                "npmRegistryServer: \"https://registry.yarnpkg.com\"\nnpmAuthToken: \"{}\"\n",
                npm_token()
            ),
            &[("CredentialPatterns", RED), ("TokenPatterns", RED)],
        ),
        unreadable(
            "home/bob/.pypirc",
            format!(
                "[pypi]\nusername = __token__\npassword = pypi-AgE{}\n",
                alnum(60)
            ),
            &[("PackageManagerAuthFiles", RED)],
        ),
        text(
            "home/alice/.s3cfg",
            format!(
                "[default]\naccess_key = {}\nsecret_key = {aws_secret}\nhost_base = s3.amazonaws.com\n",
                aws_key_id()
            ),
            &[("CloudKeyPatterns", RED), ("CredentialPatterns", RED)],
        ),
        unreadable(
            "home/bob/.boto",
            format!("[Credentials]\naws_access_key_id = {}\n", aws_key_id()),
            &[("CloudStorageCredFiles", RED)],
        ),
        text(
            "home/alice/.config/rclone/rclone.conf",
            format!(
                "[backup]\ntype = sftp\nhost = nas.internal\nuser = backup\npass = {}\n",
                alnum(32)
            ),
            &[("CredentialPatterns", RED)],
        ),
        unreadable(
            "root/.rclone.conf",
            format!("[s3]\ntype = s3\nsecret_access_key = {aws_secret}\n"),
            &[("RcloneConfig", RED)],
        ),
        text(
            "home/alice/.m2/settings.xml",
            format!(
                "<settings>\n  <servers>\n    <server>\n      <id>nexus</id>\n      <username>deploy</username>\n      <password>{}</password>\n    </server>\n  </servers>\n</settings>\n",
                alnum(16)
            ),
            &[("CredentialPatterns", RED)],
        ),
        text(
            "home/alice/.m2/settings-security.xml",
            format!(
                "<settingsSecurity>\n  <master>{{{}}}</master>\n</settingsSecurity>\n",
                b64(44)
            ),
            &[("CredentialPatterns", RED)],
        ),
        unreadable(
            "home/bob/.gradle/gradle.properties",
            format!("nexusPassword={}\n", alnum(16)),
            &[("AppCredentialPaths", RED)],
        ),
        unreadable(
            "root/.my.cnf",
            format!("[client]\nuser=root\npassword={}\n", alnum(16)),
            &[("DbCredentialFiles", RED)],
        ),
        text(
            "home/alice/.my.cnf",
            format!("[client]\nuser=alice\npassword=\"{}\"\n", alnum(16)),
            &[("CredentialPatterns", RED)],
        ),
        text(
            "home/alice/notes.txt",
            "call the vendor about the renewal\n",
            &[("TodoFiles", GREEN)],
        ),
        // system files
        text(
            "etc/shadow.bak",
            format!(
                "root:{}:19700:0:99999:7:::\ndaemon:*:19700:0:99999:7:::\n",
                yescrypt()
            ),
            &[("ShadowFiles", BLACK), ("LinuxSecrets", RED)],
        ),
        text(
            "etc/sudoers",
            "Defaults\tenv_reset\nDefaults\tsecure_path=\"/usr/sbin:/usr/bin\"\nroot\tALL=(ALL:ALL) ALL\n%sudo\tALL=(ALL:ALL) ALL\n@includedir /etc/sudoers.d\n",
            &[],
        ),
        text(
            "etc/sudoers.d/90-cloud-init-users",
            "# Created by cloud-init v. 23.4 on Mon, 01 Jan 2024\nubuntu ALL=(ALL) NOPASSWD:ALL\n",
            &[("SudoersPrivesc", YELLOW)],
        ),
        text(
            "etc/nsswitch.conf",
            "passwd:         files systemd\ngroup:          files systemd\nshadow:         files\nhosts:          files dns\n",
            &[],
        ),
        text(
            "etc/wireguard/wg0.conf",
            format!(
                "[Interface]\nAddress = 10.8.0.1/24\nListenPort = 51820\nPrivateKey = {}\n",
                wireguard_key()
            ),
            &[("CredentialPatterns", RED), ("WireguardPrivateKey", BLACK)],
        ),
        unreadable(
            "secure/wg0.conf",
            format!("[Interface]\nPrivateKey = {}\n", wireguard_key()),
            &[("WireguardConfigs", RED)],
        ),
        binary(
            "etc/krb5.keytab",
            noise(b"\x05\x02\x00\x00\x00\x45", 300),
            &[("KerberosKeytab", BLACK)],
        ),
        binary(
            "tmp/krb5cc_1000",
            noise(b"\x05\x04\x00\x0c\x00\x01", 400),
            &[("KerberosCache", RED)],
        ),
        binary(
            "etc/crypto_keyfile.bin",
            noise(b"", 512),
            &[("LuksKeyFiles", BLACK)],
        ),
        text(
            "srv/app/tls/server.crt",
            pem("CERTIFICATE", 10),
            &[("CryptoCertificates", GREEN)],
        ),
        text(
            "srv/app/tls/client.cer",
            pem("CERTIFICATE", 10),
            &[("CryptoCertificates", GREEN)],
        ),
        text(
            "srv/app/tls/ca.pem",
            pem("CERTIFICATE", 10),
            &[("CryptoCertificates", GREEN)],
        ),
        text(
            "etc/ssl/private/server.pem",
            pem("RSA ", 12),
            &[("CryptoPrivateKeys", BLACK)],
        ),
        unreadable(
            "etc/ssl/private/tls.key",
            pem("EC ", 4),
            &[("KeyFileExtensions", YELLOW)],
        ),
        text(
            "opt/app/tls/client.pem",
            pem("ENCRYPTED ", 12),
            &[("CryptoEncryptedKeys", RED)],
        ),
        text(
            "var/www/.htpasswd",
            format!("admin:{}\n", bcrypt()),
            &[("WebAuthFiles", RED), ("LinuxSecrets", RED)],
        ),
        text(
            "var/www/html/.htaccess",
            format!(
                "RewriteEngine On\nRewriteRule ^api/(.*)$ https://svc:{}@backend.internal/$1 [P]\n",
                alnum(14)
            ),
            &[("ConnectionStrings", RED)],
        ),
        unreadable(
            "var/www/private/.htaccess",
            "AuthType Basic\nAuthUserFile /etc/apache2/.htpasswd\nRequire valid-user\n",
            &[("WebAccessControlFiles", YELLOW)],
        ),
        text(
            "var/log/app/auth.log.1",
            format!(
                "Jan  2 03:14:07 web1 deploy[4410]: running mysql -u app -p{} -h db.internal\n",
                alnum(12)
            ),
            &[("CredentialPatterns", RED)],
        ),
        truncated(
            "var/log/app/huge.log",
            "2024-01-02T03:14:07Z INFO request served in 12ms\n",
            &[("LogFileExtensions", YELLOW)],
        ),
        text(
            "tmp/upload_8412.tmp",
            format!("db_password={}\n", alnum(16)),
            &[("CredentialPatterns", RED)],
        ),
        unreadable(
            "var/tmp/session.temp",
            format!("token={}\n", alnum(32)),
            &[("TempFileExtensions", YELLOW)],
        ),
        binary(
            "var/crash/core.4410",
            noise(b"\x7fELF\x02\x01\x01\x00", 600),
            &[("CoreDumpFiles", YELLOW)],
        ),
        // applications
        text(
            "srv/app/.env",
            format!("DB_HOST=db.internal\nDB_PASSWORD={}\n", alnum(20)),
            &[("EnvFiles", RED), ("CredentialPatterns", RED)],
        ),
        text(
            "dev/app.env",
            format!("SECRET_KEY={}\n", alnum(40)),
            &[("EnvFiles", RED), ("CredentialPatterns", RED)],
        ),
        text(
            "srv/app/.env.example",
            "DB_HOST=localhost\nDB_PASSWORD=changeme\n",
            &[("EnvTemplateFiles", GREEN)],
        ),
        text(
            "srv/app/README.md",
            format!(
                "# app\n\nDecode a sample token such as `{}` on jwt.io.\n",
                jwt_io_sample()
            ),
            &[("ReadmeFiles", GREEN)],
        ),
        text(
            "srv/app/CHANGELOG.md",
            "## 1.4.0\n\n- The bearer of a revoked session is now logged out.\n",
            &[("ChangelogFiles", GREEN)],
        ),
        text(
            "srv/app/LICENSE",
            "MIT License\n\nPermission is hereby granted, free of charge, to any person\n",
            &[("LicenseFiles", GREEN)],
        ),
        text(
            "srv/app/Makefile",
            "build:\n\tcargo build --release\n",
            &[("MakefileFiles", GREEN)],
        ),
        text(
            "srv/app/src/models/user.ts",
            "export interface User {\n  id: number;\n  email: string;\n  password: string;\n}\n",
            &[],
        ),
        text(
            "srv/app/docker-compose.yml",
            format!(
                "services:\n  db:\n    image: postgres:16\n    environment:\n      POSTGRES_USER: app\n      POSTGRES_PASSWORD: {}\n",
                alnum(18)
            ),
            &[("CredentialPatterns", RED)],
        ),
        text(
            "srv/app/config/application.properties",
            format!(
                "spring.datasource.url=jdbc:oracle:thin:scott/{}@db.internal:1521/ORCL\nreports.url=jdbc:sqlserver://sql.internal:1433;databaseName=rpt;user=rpt;password={}\nserver.ssl.keyStorePassword={}\n",
                alnum(12),
                alnum(14),
                alnum(16)
            ),
            &[("ConnectionStrings", RED), ("CredentialPatterns", RED)],
        ),
        text(
            "srv/app/config/secrets.json",
            format!("{{\n  \"api_key\": \"{}\"\n}}\n", alnum(32)),
            &[("CredentialPatterns", RED)],
        ),
        truncated(
            "srv/app/config/credentials.txt",
            "service accounts are listed below\n",
            &[("GenericSecretsFiles", YELLOW)],
        ),
        text(
            "srv/app/config/settings.yml",
            format!("heroku_api_key: {}\nalgolia_admin: {}\n", uuid(), hex(32)),
            &[("CredentialPatterns", RED), ("VendorKeywordSecrets", RED)],
        ),
        text(
            "srv/app/config/app.ini",
            format!("[upstream]\napi_token = {}\n", alnum(32)),
            &[("ApiTokenAssignments", RED)],
        ),
        text(
            "srv/app/config/service.txt",
            format!("issued: {}\n", jwt()),
            &[("JwtTokens", RED)],
        ),
        text(
            "srv/app/notebooks/job.py",
            format!(
                "DATABRICKS_HOST = \"https://adb-1.azuredatabricks.net\"\nDATABRICKS_TOKEN = \"{}\"\n",
                ["da", "pi", &hex(32)].concat()
            ),
            &[("VendorPrefixTokens", RED)],
        ),
        text(
            "srv/app/hooks/notify.sh",
            format!(
                "curl -X POST https://hooks.slack.com/services/T{}/B{}/{}\n",
                upper(10),
                upper(10),
                alnum(24)
            ),
            &[("TokenPatterns", RED)],
        ),
        text(
            "srv/app/.git/config",
            format!(
                "[remote \"origin\"]\n\turl = https://x-access-token:{}@github.com/acme/app.git\n",
                github_token()
            ),
            &[
                ("ConnectionStrings", RED),
                ("CredentialPatterns", RED),
                ("TokenPatterns", RED),
            ],
        ),
        text(
            "srv/app/.git/modules/lib/config",
            format!(
                "[remote \"origin\"]\n\turl = https://ci:{}@gitlab.internal/acme/lib.git\n",
                github_token()
            ),
            &[("ConnectionStrings", RED), ("TokenPatterns", RED)],
        ),
        text(
            "srv/app/db/V2__users.sql",
            format!(
                "CREATE USER app_rw IDENTIFIED BY '{}';\nGRANT ALL ON app.* TO app_rw;\n",
                alnum(14)
            ),
            &[("SqlAccountCreation", RED)],
        ),
        text(
            "srv/app/k8s/db-secret.yaml",
            format!(
                "apiVersion: v1\nkind: Secret\nmetadata:\n  name: db\ntype: Opaque\ndata:\n  password: {}\n",
                b64(24)
            ),
            &[
                ("CredentialPatterns", RED),
                ("KubernetesSecretManifests", YELLOW),
            ],
        ),
        text(
            "srv/app/ansible/group_vars/prod/vault.yml",
            format!("$ANSIBLE_VAULT;1.1;AES256\n{}\n{}\n", hex(80), hex(80)),
            &[("AnsibleVaultBlobs", YELLOW)],
        ),
        text(
            "srv/app/ansible/.vault_pass.txt",
            format!("{}\n", alnum(24)),
            &[("VaultPasswordFiles", RED)],
        ),
        text(
            "srv/app/infra/azure.tfvars",
            format!(
                "azure_tenant_id = \"{}\"\nlocation = \"westeurope\"\n",
                uuid()
            ),
            &[("AzureIdentifiers", GREEN)],
        ),
        text(
            "srv/app/infra/rds.yaml",
            format!(
                "Resources:\n  Db:\n    Type: AWS::RDS::DBInstance\n    Properties:\n      MasterUsername: admin\n      MasterUserPassword: \"{}\"\n",
                alnum(18)
            ),
            &[("CredentialPatterns", RED)],
        ),
        text(
            "srv/app/infra/terraform.tfstate",
            format!(
                "{{\n  \"version\": 4,\n  \"resources\": [{{\"instances\": [{{\"attributes\": {{\"password\": \"{}\"}}}}]}}]\n}}\n",
                alnum(20)
            ),
            &[("CredentialPatterns", RED)],
        ),
        unreadable(
            "srv/app/infra/prod/terraform.tfstate",
            "{\"version\": 4}\n",
            &[("TerraformState", RED)],
        ),
        text(
            "srv/app/config/secrets.yml",
            format!("production:\n  secret_key_base: {}\n", hex(128)),
            &[("CredentialPatterns", RED)],
        ),
        utf16(
            "srv/app/scripts/deploy.ps1",
            format!(
                "$pw = ConvertTo-SecureString \"{}\" -AsPlainText -Force\r\nNew-LocalUser svc -Password $pw\r\n",
                alnum(16)
            ),
            &[("CredentialPatterns", RED)],
        ),
        text(
            "var/www/html/wp-config.php",
            format!(
                "<?php\ndefine( 'DB_NAME', 'wordpress' );\ndefine( 'DB_USER', 'wp' );\ndefine( 'DB_PASSWORD', '{}' );\ndefine( 'AUTH_KEY', '{}' );\n",
                alnum(16),
                alnum(64)
            ),
            &[("CredentialPatterns", RED)],
        ),
        text(
            "var/www/wiki/LocalSettings.php",
            format!(
                "<?php\n$wgDBserver = \"db.internal\";\n$wgDBuser = \"wiki\";\n$wgDBpassword = \"{}\";\n",
                alnum(16)
            ),
            &[("CredentialPatterns", RED)],
        ),
        unreadable(
            "var/www/joomla/configuration.php",
            format!(
                "<?php\nclass JConfig {{\n  public $password = '{}';\n}}\n",
                alnum(16)
            ),
            &[("WebAppSecretConfigs", RED)],
        ),
        text(
            "var/lib/jenkins/credentials.xml",
            format!(
                "<com.cloudbees.plugins.credentials.SystemCredentialsProvider>\n  <password>{{{}}}</password>\n</com.cloudbees.plugins.credentials.SystemCredentialsProvider>\n",
                b64(44)
            ),
            &[("CredentialPatterns", RED)],
        ),
        unreadable(
            "var/lib/jenkins/jobs/deploy/credentials.xml",
            "<list/>\n",
            &[("CiCdCredentials", RED), ("GenericSecretsFiles", YELLOW)],
        ),
        text(
            "var/lib/jenkins/secrets/master.key",
            hex(256),
            &[("DiagnosticSecretFiles", RED), ("JenkinsSecrets", RED)],
        ),
        binary(
            "var/lib/jenkins/secrets/hudson.util.Secret",
            noise(b"", 272),
            &[("JenkinsSecrets", RED)],
        ),
        text(
            "var/lib/docker/overlay2/3f9a0c7e1b5d82f43f9a0c7e1b5d82f4/diff/app/.env",
            format!("REDIS_PASSWORD={}\n", alnum(20)),
            &[("EnvFiles", RED), ("CredentialPatterns", RED)],
        ),
        binary(
            "var/lib/docker/overlay2/3f9a0c7e1b5d82f43f9a0c7e1b5d82f4/diff/usr/bin/tool",
            noise(b"\x7fELF", 200),
            &[],
        )
        .plan(ExpectPlan::Pruned("DiscardContainerRootfsSystemDirs")),
        // Windows and network devices
        utf16(
            "deploy/unattend.xml",
            format!(
                "<?xml version=\"1.0\" encoding=\"utf-16\"?>\r\n<unattend>\r\n  <UserAccounts>\r\n    <AdministratorPassword>\r\n      <Value>{}</Value>\r\n      <PlainText>true</PlainText>\r\n    </AdministratorPassword>\r\n  </UserAccounts>\r\n</unattend>\r\n",
                alnum(14)
            ),
            &[("CredentialPatterns", RED)],
        ),
        unreadable(
            "deploy/sysprep.inf",
            "[GuiUnattended]\nAdminPassword=*\n",
            &[("DeploymentConfigs", RED)],
        ),
        binary(
            "Windows/System32/config/SAM",
            noise(b"regf\x01\x00\x00\x00", 4096),
            &[("WindowsRegistryHive", BLACK)],
        ),
        unreadable(
            "Windows/System32/config/SECURITY",
            "regf",
            &[("WindowsRegistryHiveNames", YELLOW)],
        ),
        binary(
            "Windows/NTDS/ntds.dit",
            noise(b"\xef\xcd\xab\x89", 2048),
            &[("WindowsHashFiles", BLACK)],
        ),
        binary(
            "Windows/Temp/lsass.dmp",
            noise(b"MDMP\x93\xa7", 2048),
            &[("MemoryDumpsBlack", BLACK), ("MemoryDumpsYellow", YELLOW)],
        ),
        binary(
            "srv/crash/app.dmp",
            noise(b"MDMP\x93\xa7", 1024),
            &[("MemoryDumpsYellow", YELLOW)],
        ),
        utf16(
            "Users/bob/Desktop/prod.rdp",
            "full address:s:10.0.0.5\r\nusername:s:CORP\\bob\r\n",
            &[("RdpFiles", YELLOW)],
        ),
        text(
            "Users/bob/AppData/Roaming/MobaXterm/MobaXterm.ini",
            format!(
                "[Bookmarks]\nSubRep=\n[Passwords]\nssh22:root@10.0.0.5={}\n",
                b64(40)
            ),
            &[("RemoteAccessConfigs", RED)],
        ),
        binary(
            "Users/bob/Library/Keychains/login.keychain-db",
            noise(b"kych\x00\x01\x00\x00", 1024),
            &[("MacOsKeychainFiles", BLACK)],
        ),
        binary(
            "Users/bob/Documents/vault.psafe3",
            noise(b"PWS3", 512),
            &[("PasswordManagerExtensions", BLACK)],
        ),
        binary(
            "Users/bob/Documents/Passwords.kdbx",
            noise(b"\x03\xd9\xa2\x9a\x67\xfb\x4b\xb5", 1024),
            &[("KeePassDatabases", BLACK)],
        ),
        binary(
            "Users/bob/Documents/passwords.xlsx",
            noise(b"PK\x03\x04", 1024),
            &[("PasswordFiles", RED)],
        ),
        binary(
            "Users/bob/certs/cert.pfx",
            noise(b"\x30\x82\x09\xd1\x02\x01\x03", 1024),
            &[("PrivateKeyContainers", RED)],
        ),
        text(
            "Users/bob/.ssh/mykey.ppk",
            format!(
                "PuTTY-User-Key-File-3: ssh-ed25519\nEncryption: none\nComment: bob\nPublic-Lines: 2\n{}\nPrivate-Lines: 1\n{}\n",
                b64(64),
                b64(44)
            ),
            &[("PuttyKeys", BLACK), ("CryptoPrivateKeys", BLACK)],
        ),
        text(
            "netops/running-config",
            format!(
                "hostname core1\nenable secret 9 $9${}${}\n",
                alnum(14),
                alnum(43)
            ),
            &[
                ("NetworkDeviceConfigs", BLACK),
                ("NetworkCredentialPatterns", RED),
            ],
        ),
        text(
            "netops/backups/router1-confg",
            format!(
                "hostname router1\nenable secret 5 $1${}${}\nusername admin privilege 15 secret 9 $9${}${}\nsnmp-server community {} RO\n",
                alnum(4),
                alnum(22),
                alnum(14),
                alnum(43),
                alnum(12)
            ),
            &[("LinuxSecrets", RED), ("NetworkCredentialPatterns", RED)],
        ),
        unreadable(
            "netops/backups/core-sw2-confg",
            "hostname core-sw2\n",
            &[("CiscoConfigBackups", YELLOW)],
        ),
        unreadable(
            "netops/vpn/office.tblk",
            "client\nremote vpn.internal 1194\n",
            &[("VpnConfigFiles", RED)],
        ),
        text(
            "netops/vpn/client.ovpn",
            format!(
                "client\nremote vpn.internal 1194\n<ca>\n{}</ca>\n<key>\n{}</key>\n",
                pem("CERTIFICATE", 6),
                pem("", 8)
            ),
            &[("CryptoPrivateKeys", BLACK)],
        ),
        binary(
            "netops/captures/eth0.pcap",
            noise(b"\xd4\xc3\xb2\xa1\x02\x00\x04\x00", 1024),
            &[("PacketCaptures", YELLOW)],
        ),
        text(
            "home/deploy/deploy_key",
            pem("OPENSSH ", 12),
            &[("CryptoPrivateKeys", BLACK), ("SshCustomKeyNames", RED)],
        ),
        // stores and opaque binaries
        binary(
            "srv/vm/build.vmdk",
            noise(b"KDMV\x01\x00\x00\x00", 2048),
            &[("DiskImageExtensions", BLACK)],
        ),
        binary(
            "srv/mssql/data/app.mdf",
            noise(b"\x01\x0f\x00\x00", 2048),
            &[("DatabaseFileExtensions", BLACK)],
        ),
        binary(
            "srv/app/data/app.sqlite",
            noise(b"SQLite format 3\x00", 2048),
            &[("GenericDatabaseFiles", YELLOW)],
        ),
        binary(
            "srv/app/conf/server.jks",
            noise(b"\xfe\xed\xfe\xed\x00\x00\x00\x02", 1024),
            &[("JavaKeyStoreExtensions", BLACK)],
        ),
        binary(
            "opt/cyberark/Vault/VaultEmergency.pass",
            noise(b"", 512),
            &[("CyberArkPamFiles", BLACK)],
        ),
        binary(
            "opt/cyberark/app.cred",
            noise(b"", 512),
            &[("CyberArkCredFiles", RED)],
        ),
        binary(
            "opt/tools/bin/helper",
            noise(b"\x7fELF\x02\x01\x01\x00", 400),
            &[("SuidBinaries", YELLOW)],
        )
        .mode(0o4755),
        binary(
            "opt/tools/bin/report",
            noise(b"\x7fELF\x02\x01\x01\x00", 400),
            &[("SgidBinaries", YELLOW)],
        )
        .mode(0o2755),
        text(
            "srv/share/export.csv",
            "id,total\n1,20\n",
            &[("WorldWritableFiles", YELLOW)],
        )
        .mode(0o666),
        binary(
            "srv/backups/db_backup.sql.gz",
            noise(b"\x1f\x8b\x08\x00", 1024),
            &[("HighValueArchiveNames", YELLOW)],
        )
        .plan(ExpectPlan::NameOnly),
        // discarded by name; each body would otherwise be a finding
        discarded(
            "srv/app/static/logo.png",
            "DiscardMediaExtensions",
            pem("RSA ", 4),
        ),
        discarded(
            "srv/app/build/libauth.so",
            "DiscardBinaryExtensions",
            pem("RSA ", 4),
        ),
        discarded(
            "srv/app/src/include/config.h",
            "DiscardHeaderFiles",
            pem("RSA ", 4),
        ),
        discarded(
            "srv/app/po/de.po",
            "DiscardLocalizationFiles",
            pem("RSA ", 4),
        ),
        discarded(
            "srv/app/static/app.min.js",
            "DiscardMinifiedFiles",
            pem("RSA ", 4),
        ),
        discarded(
            "srv/releases/v1.4.tar.gz",
            "DiscardArchiveExtensions",
            pem("RSA ", 4),
        ),
        discarded(
            "srv/app/docs/manual.pdf",
            "DiscardDocumentExtensions",
            pem("RSA ", 4),
        ),
        discarded(
            "srv/app/bin/setup.exe",
            "DiscardExecutableExtensions",
            pem("RSA ", 4),
        ),
        discarded(
            "srv/app/models/weights.npy",
            "DiscardSerializedDataExtensions",
            pem("RSA ", 4),
        ),
        discarded(
            "srv/app/package.json",
            "DiscardNoisyConfigFiles",
            pem("RSA ", 4),
        ),
        discarded(
            "u01/app/oracle/diag/alert.trc",
            "DiscardOracleProductExtensions",
            pem("RSA ", 4),
        ),
        discarded(
            "srv/app/docs/guide.pod",
            "DiscardDocFormatExtensions",
            pem("RSA ", 4),
        ),
        // pruned directories; each body would otherwise be a finding
        pruned(
            "srv/app/node_modules/pkg/.env",
            "DiscardBoringDirs",
            format!("DB_PASSWORD={}\n", alnum(16)),
        ),
        pruned(
            "srv/app/vendor/acme/lib/tests/fixtures/config.php",
            "DiscardToolCacheChildren",
            format!("<?php $password = \"{}\";\n", alnum(16)),
        ),
        pruned(
            "srv/app/.git/objects/ab/cdef0123",
            "DiscardToolCacheChildren",
            pem("RSA ", 4),
        ),
        pruned(
            "etc/ssl/certs/ssl-cert-snakeoil.pem",
            "DiscardLinuxSystemPathsNested",
            pem("CERTIFICATE", 6),
        ),
        pruned(
            "usr/share/doc/x/test.pem",
            "DiscardLinuxSystemPathsNested",
            pem("RSA ", 4),
        ),
        pruned(
            "u01/app/oracle/product/19c/OPatch/README.txt",
            "DiscardOracleVendorDirs",
            format!("password={}\n", alnum(16)),
        ),
        pruned(
            "u01/app/oracle/product/19c/rdbms/admin/catalog.sql",
            "DiscardOracleVendorDirsNested",
            format!("CREATE USER x IDENTIFIED BY {};\n", alnum(12)),
        ),
        pruned(
            "u01/app/oracle/product/19c/network/lib/env.mk",
            "DiscardOracleInstallLibDirs",
            format!("password={}\n", alnum(16)),
        ),
        pruned(
            "opt/python/lib/python3.11/secrets_test.py",
            "DiscardLanguageRuntimePaths",
            pem("RSA ", 4),
        ),
        pruned(
            "opt/pyapp/foo-1.0.dist-info/RECORD",
            "DiscardPackageMetadataDirs",
            pem("RSA ", 4),
        ),
        pruned(
            "var/lib/docker/overlay2/3f9a0c7e1b5d82f43f9a0c7e1b5d82f4/merged/app/.env",
            "DiscardContainerRuntimePaths",
            format!("DB_PASSWORD={}\n", alnum(16)),
        ),
        pruned(
            "opt/m2crypto/demo/rsa/server.pem",
            "DiscardPythonDemoDirs",
            pem("RSA ", 4),
        ),
    ]
}

#[must_use]
pub fn scope_cases() -> Vec<ScopeCase> {
    use Scope::{Dir, Export};
    use ScopeExpect::{Discard, Hits};
    let case = |scope, path, expect| ScopeCase {
        scope,
        path,
        expect,
    };
    let mut cases: Vec<ScopeCase> = [
        "/home", "/root", "/etc", "/opt", "/var/www", "/srv", "/export", "/exports", "/backup",
        "/backups", "/data", "/share", "/nfs", "/mnt",
    ]
    .map(|path| case(Export, path, Hits(&[("InterestingExports", GREEN)])))
    .into();
    cases.extend([
        case(Dir, "/proc/1", Discard("DiscardLinuxSystemRoots")),
        case(Dir, "/dev", Discard("DiscardLinuxSystemRoots")),
        case(Dir, "/usr/bin", Discard("DiscardLinuxSystemRoots")),
        case(
            Dir,
            "/tmp/systemd-private-3f9a-chronyd.service-x1",
            Discard("DiscardLinuxSystemRoots"),
        ),
        case(Dir, "/srv/data/dev", Hits(&[])),
        case(Dir, "/devops", Hits(&[])),
        case(Dir, "/tmp", Hits(&[])),
        case(Dir, "/home/u/.ssh", Hits(&[("InterestingSshDir", GREEN)])),
        case(Dir, "/home/u/.aws", Hits(&[("InterestingAwsDir", GREEN)])),
        case(Dir, "/home/u/.kube", Hits(&[("InterestingKubeDir", GREEN)])),
        case(
            Dir,
            "/home/u/.gnupg",
            Hits(&[("InterestingGnupgDir", GREEN)]),
        ),
        case(Dir, "/home/u/.pki", Hits(&[("InterestingPkiDir", GREEN)])),
        case(
            Dir,
            "/home/u/.password-store",
            Hits(&[("InterestingPasswordStoreDir", GREEN)]),
        ),
        case(Export, "/srv/nfs/rootsquash", Hits(&[])),
        case(Export, "/usr/share", Discard("DiscardBoringExports")),
        case(
            Export,
            "/export/.snapshot",
            Discard("DiscardSnapshotExports"),
        ),
    ]);
    cases
}

/// A routed file: the plan label ([`ExpectPlan::label`]) and the sorted hits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Routed {
    pub plan: String,
    pub hits: Vec<(String, Triage)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Scan,
    Enumerate,
}

/// `chown` applies each case's owner and mode (root only).
pub fn write(dir: &Path, chown: bool) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    for case in cases() {
        let path = dir.join(case.path);
        let parent = path.parent().unwrap_or(dir);
        fs::create_dir_all(parent)?;
        fs::write(&path, case.body.bytes())?;
        if chown {
            std::os::unix::fs::chown(&path, Some(case.uid), Some(case.uid))?;
            fs::set_permissions(&path, fs::Permissions::from_mode(case.mode))?;
        }
    }
    if chown {
        set_dir_modes(dir)?;
    }
    Ok(())
}

fn set_dir_modes(dir: &Path) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(dir, fs::Permissions::from_mode(0o755))?;
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            set_dir_modes(&entry.path())?;
        }
    }
    Ok(())
}

/// Every case routed the way a scan of `root` would: directory pruning under the root's mask,
/// the metadata phase, the read it plans (capped at [`READ_CAP`]), the content phase and the
/// report policy. Keyed by the case path.
#[must_use]
pub fn route(rules: &RuleSet, root: &str, mode: Mode) -> BTreeMap<&'static str, Routed> {
    let mut walk = Walk::new(rules, root);
    cases()
        .iter()
        .map(|case| {
            let routed = match walk.pruned_by(case.path) {
                Some(rule) => Routed {
                    plan: format!("pruned:{rule}"),
                    hits: Vec::new(),
                },
                None => classify_file(rules, &walk.abs(case.path), case, mode),
            };
            (case.path, routed)
        })
        .collect()
}

/// The directory hits a walk of the corpus at `root` reports (both modes), keyed by the path
/// relative to the corpus. Directories inside a pruned tree are never reached.
#[must_use]
pub fn dir_hits(rules: &RuleSet, root: &str) -> BTreeMap<&'static str, Vec<(String, Triage)>> {
    let mut walk = Walk::new(rules, root);
    for case in cases() {
        walk.pruned_by(case.path);
    }
    walk.dirs
}

struct Walk<'a> {
    rules: &'a RuleSet,
    root: &'a str,
    mask: RuleMask,
    dirs: BTreeMap<&'static str, Vec<(String, Triage)>>,
}

impl<'a> Walk<'a> {
    fn new(rules: &'a RuleSet, root: &'a str) -> Self {
        Self {
            rules,
            root: root.trim_end_matches('/'),
            mask: rules.discard_mask(&DirSubject::new(root)),
            dirs: BTreeMap::new(),
        }
    }

    fn abs(&self, rel: &str) -> String {
        format!("{}/{rel}", self.root)
    }

    /// Visits the directories above `file` from the root down and stops at a pruned one.
    fn pruned_by(&mut self, file: &'static str) -> Option<&'a str> {
        for (i, _) in file.match_indices('/') {
            let dir = &file[..i];
            let verdict = self
                .rules
                .classify_dir(&DirSubject::new(&self.abs(dir)), &self.mask);
            if let Some(id) = verdict.discard {
                return Some(self.rules.info(id).name);
            }
            if !verdict.hits.is_empty() {
                self.dirs.insert(dir, sorted(&verdict.hits));
            }
        }
        None
    }
}

fn classify_file(rules: &RuleSet, path: &str, case: &Case, mode: Mode) -> Routed {
    let bytes = case.body.bytes();
    let meta = case.meta(bytes.len() as u64);
    let verdict = rules.classify_meta(&FileSubject::new(path, &meta));
    let plan = match verdict.plan() {
        Plan::Discard { rule } => format!("discard:{}", rules.info(*rule).name),
        Plan::NameOnly => ExpectPlan::NameOnly.label(),
        Plan::ReadContent(_) => ExpectPlan::Read.label(),
    };
    let content = match (verdict.content_plan(), mode) {
        (Some(plan), Mode::Scan) if case.body.is_read() => {
            let cap = usize::try_from(READ_CAP).expect("cap fits usize");
            let read = &bytes[..bytes.len().min(cap)];
            let view = ContentView::new(read, read.len() < bytes.len(), plan.decode_hint());
            Some(rules.classify_content(&view, plan))
        }
        _ => None,
    };
    Routed {
        plan,
        hits: sorted(&verdict.finish(content)),
    }
}

#[must_use]
pub fn sorted(hits: &[RuleHit]) -> Vec<(String, Triage)> {
    let mut out: Vec<_> = hits
        .iter()
        .map(|h| (h.rule_name.to_string(), h.triage))
        .collect();
    out.sort();
    out
}
