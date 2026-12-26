//! Rows checked in memory only, so the lab tree holds one file per format. Values are assembled
//! from fragments like the corpus.

use super::corpus::{
    alnum, b64, bcrypt, hex, jwt, jwt_io_sample, pem, upper, uuid, wireguard_key, yescrypt,
};

/// Unread files by path: the exact rules that report the name.
pub const NAMES: &[(&[&str], &[&str])] = &[
    (
        &["SshPrivateKeys"],
        &[
            "/home/u/.ssh/id_ed25519",
            "/home/u/.ssh/id_ecdsa_sk",
            "/home/u/.ssh/id_rsa.bak",
            "/root/ID_DSA",
        ],
    ),
    (
        &["KeePassDatabases"],
        &["/home/u/DB.KDBX", "/srv/secrets.kdbx.old", "/srv/old.kdb"],
    ),
    (
        &["ShadowFiles"],
        &[
            "/etc/shadow",
            "/etc/shadow-",
            "/etc/gshadow",
            "/etc/master.passwd",
        ],
    ),
    (
        &["CloudCredentialPaths"],
        &[
            "/home/u/.azure/accessTokens.json",
            "/home/u/.azure/msal_token_cache.json",
            "/home/u/.azure/msal_token_cache.bin",
            "/home/u/.config/gcloud/legacy_credentials/u@corp/adc.json",
        ],
    ),
    (
        &["CloudCredentialPaths", "GenericDatabaseFiles"],
        &[
            "/home/u/.config/gcloud/credentials.db",
            "/home/u/.config/gcloud/access_tokens.db",
        ],
    ),
    (
        &["LuksKeyFiles"],
        &[
            "/etc/luks-keyfile",
            "/crypto_keyfile.bin",
            "/etc/keys/disk.keyfile",
        ],
    ),
    (&["KeyFileExtensions", "LuksKeyFiles"], &["/etc/luks.key"]),
    (
        &["PasswordManagerExtensions"],
        &["/home/u/.local/share/kwalletd/kdewallet.kwl"],
    ),
    (&["PuttyKeys"], &["/home/u/MYKEY.PPK"]),
    (&["WindowsHashFiles"], &["/srv/ad/NTDS.DIT"]),
    (
        &["MemoryDumpsBlack", "MemoryDumpsYellow"],
        &["/srv/crash/MEMORY.DMP"],
    ),
    (
        &["CyberArkPamFiles", "KeyFileExtensions"],
        &["/srv/pam/backup.key", "/srv/pam/Server.key"],
    ),
    (
        &["CyberArkCredFiles", "CyberArkPamFiles"],
        &["/srv/pam/Psmapp.cred"],
    ),
    (
        &["GnupgPrivateKeyrings", "KeyFileExtensions"],
        &["/home/u/.gnupg/private-keys-v1.d/0A1B2C3D.key"],
    ),
    (
        &["EnvFiles"],
        &[
            "/srv/app/.env.production",
            "/srv/app/.env_test",
            "/srv/app/config.env",
            "/srv/app/.env.backup",
        ],
    ),
    (
        &["EnvTemplateFiles"],
        &[
            "/srv/app/.env.sample",
            "/srv/app/.env_template",
            "/srv/app/.env.dist",
        ],
    ),
    (
        &["TerraformState"],
        &[
            "/srv/infra/terraform.tfstate.backup",
            "/srv/infra/.terraform/terraform.tfstate",
        ],
    ),
    (
        &["HistoryFiles"],
        &[
            "/home/u/.zsh_history",
            "/home/u/.dbshell",
            "/srv/u/PSReadLine/ConsoleHost_history.txt",
        ],
    ),
    (&["CloudStorageCredFiles"], &["/home/u/.s3cfg"]),
    (&["RcloneConfig"], &["/home/u/.config/rclone/rclone.conf"]),
    (
        &["AppCredentialPaths"],
        &[
            "/home/u/.gem/credentials",
            "/home/u/.m2/settings.xml",
            "/home/u/.m2/settings-security.xml",
            "/home/u/.gradle/gradle.properties",
        ],
    ),
    (
        &["PasswordFiles"],
        &["/srv/share/passwords.txt", "/srv/share/wifi_password.docx"],
    ),
    (
        &["VaultPasswordFiles"],
        &[
            "/srv/ansible/vault.pass",
            "/srv/ansible/.vault_password",
            "/srv/ansible/ansible_vault_pass",
            "/srv/ansible/vault_password_file",
            "/srv/ansible/vault-password.sh",
        ],
    ),
    (
        &["WebAppSecretConfigs"],
        &[
            "/var/www/html/wp-config.php.orig",
            "/srv/pma/config.inc.php",
            "/srv/rails/config/database.yml",
        ],
    ),
    (
        &["PackageManagerAuthFiles"],
        &["/home/u/.npmrc", "/home/u/.yarnrc.yml", "/home/u/.gemrc"],
    ),
    (
        &["DiagnosticSecretFiles"],
        &[
            "/home/u/.netrc",
            "/srv/users/u/_netrc",
            "/home/u/.mylogin.cnf",
            "/home/u/.config/google-chrome/Default/Login Data",
            "/home/u/.terraform.d/credentials.tfrc.json",
            "/var/lib/jenkins/secrets/initialAdminPassword",
        ],
    ),
    (
        &["DiagnosticSecretFiles", "GenericDatabaseFiles"],
        &["/home/u/.mozilla/firefox/x.default/key4.db"],
    ),
    (
        &["DeploymentConfigs"],
        &[
            "/srv/deploy/Autounattend.xml",
            "/srv/deploy/unattended.xml",
            "/srv/mdt/Control/CustomSettings.ini",
            "/srv/mdt/Control/Bootstrap.ini",
            "/srv/deploy/sysprep.xml",
        ],
    ),
    (&["RemoteAccessConfigs"], &["/srv/u/confCons.xml"]),
    (
        &["WireguardConfigs"],
        &["/etc/wireguard/office.conf", "/home/u/vpn/wg12.conf"],
    ),
    (&["PrivateKeyContainers"], &["/srv/tls/bundle.p12"]),
    (&["SshCustomKeyNames"], &["/home/u/.ssh/github-key"]),
    (
        &["KerberosCache"],
        &[
            "/tmp/krb5cc_1000",
            "/home/u/krb5cc",
            "/home/u/tickets/admin.ccache",
            "/home/u/loot/ticket.kirbi",
        ],
    ),
    (
        &["KubernetesConfigs"],
        &[
            "/home/u/.kube/config",
            "/home/u/.kube/prod.conf",
            "/srv/clusters/kubeconfig",
            "/srv/clusters/prod.kubeconfig",
            "/etc/kubernetes/kubelet.conf",
        ],
    ),
    (
        &["CloudConfigPaths"],
        &["/home/u/.aws/config", "/home/u/.azure/azureProfile.json"],
    ),
    (
        &["WindowsRegistryHiveNames"],
        &["/srv/loot/SAM", "/srv/loot/system.hiv"],
    ),
    (&["LogFileExtensions"], &["/var/log/auth.log.1"]),
    (&["GenericDatabaseFiles"], &["/srv/app/data.sqlite3"]),
    (&["CoreDumpFiles"], &["/srv/app/core"]),
    (
        &["HighValueArchiveNames"],
        &[
            "/srv/backups/etc-backup.tar.gz",
            "/home/u/id_rsa.ZIP",
            "/srv/share/secrets.kdbx.zip",
            "/srv/share/passwords.pdf",
            "/srv/share/prod.sql.zst",
            "/srv/share/creds.zip",
            "/srv/share/mycreds.7z",
            "/srv/share/aws-credentials.tar.gz",
            "/srv/share/cred_backup.zip",
            "/srv/share/db.cred.zip",
            "/srv/share/cred2024.tgz",
        ],
    ),
    (
        &["SshPrivateKeys"],
        &["/home/u/.ssh/id_ecdsa", "/home/u/.ssh/id_ed25519_sk"],
    ),
    (&["ShadowFiles"], &["/etc/gshadow-"]),
    (
        &["DiskImageExtensions"],
        &[
            "/srv/vm/a.qcow2",
            "/srv/vm/a.vdi",
            "/srv/vm/a.vhd",
            "/srv/vm/a.vhdx",
        ],
    ),
    (&["DatabaseFileExtensions"], &["/srv/db/app.ldf"]),
    (&["NetworkDeviceConfigs"], &["/srv/net/startup-config"]),
    (&["CyberArkPamFiles"], &["/srv/pam/CredFile"]),
    (
        &["JavaKeyStoreExtensions"],
        &["/srv/app/a.keystore", "/srv/app/a.p8"],
    ),
    (&["MacOsKeychainFiles"], &["/srv/u/login.keychain"]),
    (
        &["HistoryFiles"],
        &[
            "/home/u/.sh_history",
            "/home/u/.mysql_history",
            "/home/u/.psql_history",
            "/home/u/.python_history",
            "/home/u/.node_repl_history",
            "/home/u/.lesshst",
            "/home/u/.viminfo",
        ],
    ),
    (&["CloudStorageCredFiles"], &["/home/u/.boto"]),
    (&["RcloneConfig"], &["/home/u/.rclone.conf"]),
    (&["VpnConfigFiles"], &["/srv/vpn/corp.tblk"]),
    (&["WebAppSecretConfigs"], &["/srv/www/configuration.php"]),
    (
        &["PackageManagerAuthFiles"],
        &["/home/u/.pypirc", "/home/u/.yarnrc"],
    ),
    (
        &["DiagnosticSecretFiles"],
        &[
            "/home/u/.dockercfg",
            "/home/u/.esmtprc",
            "/home/u/logins.json",
            "/home/u/recentservers.xml",
            "/home/u/sitemanager.xml",
            "/home/u/filezilla.xml",
        ],
    ),
    (&["TempFileExtensions"], &["/srv/app/a.temp"]),
    (
        &["PacketCaptures"],
        &["/srv/cap/a.pcapng", "/srv/cap/a.cap"],
    ),
    (&["SshInfoFiles"], &["/home/u/.ssh/authorized_keys"]),
    (
        &["MakefileFiles"],
        &[
            "/srv/app/Rakefile",
            "/srv/app/Vagrantfile",
            "/srv/app/Jenkinsfile",
            "/srv/app/Procfile",
        ],
    ),
];

/// Directories by the Discard rule that prunes them, at least one for each pattern.
pub const PRUNED: &[(&str, &[&str])] = &[
    (
        "DiscardBoringDirs",
        &[
            "/srv/app/venv",
            "/lost+found",
            "/data/.snapshots",
            "/srv/Node_Modules",
        ],
    ),
    (
        "DiscardToolCacheChildren",
        &[
            "/home/u/.m2/repository",
            "/home/u/.gradle/caches",
            "/home/u/.cargo/registry",
            "/home/u/.cargo/git",
            "/srv/app/.git/objects",
            "/srv/app/.git/hooks",
            "/srv/app/.git/modules/a/b/refs",
            "/srv/app/.hg/store",
            "/home/u/.composer/cache",
            "/srv/infra/.terraform/providers",
            "/home/u/.pub-cache/hosted",
            "/home/u/.local/lib",
            "/home/u/.local/share/containers",
            "/srv/app/vendor/github.com",
            "/srv/app/vendor/acme/lib/spec",
            "/srv/app/.bundle/cache",
        ],
    ),
    ("DiscardOracleVendorDirs", &["/u01/app/cfgtoollogs"]),
    (
        "DiscardLinuxSystemRoots",
        &[
            "/dev/shm",
            "/run",
            "/sbin",
            "/snap",
            "/usr/sbin",
            "/usr/include",
            "/usr/lib/firmware",
            "/usr/lib/python3",
            "/usr/local/bin",
            "/lib/modules",
            "/var/lib/flatpak",
            "/var/cache/pip",
            "/tmp/systemd-private-0a1b-chronyd.service-x",
            "/tmp/.X11-unix",
            "/var/tmp/systemd-private-0a1b-chronyd.service-x",
        ],
    ),
    (
        "DiscardContainerRootfsSystemDirs",
        &[
            "/var/lib/docker/overlay2/3f9a/diff/lib64",
            "/var/lib/docker/overlay2/3f9a/diff/usr/share",
            "/var/lib/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots/42/fs/usr/lib",
            "/var/lib/lxc/web/rootfs/proc",
        ],
    ),
    (
        "DiscardLinuxSystemPathsNested",
        &[
            "/backups/host/usr/share/doc/pkg",
            "/usr/share/man",
            "/usr/share/info",
            "/usr/share/help",
            "/usr/share/gtk-doc",
            "/usr/share/licenses",
            "/opt/app/man/man3p",
            "/opt/app/man/cat5",
            "/usr/share/locale",
            "/usr/share/zoneinfo",
            "/usr/share/i18n",
            "/usr/lib/locale",
            "/usr/share/fonts",
            "/usr/share/icons",
            "/usr/share/themes",
            "/usr/share/pixmaps",
            "/usr/share/sounds",
            "/usr/share/wallpapers",
            "/usr/share/backgrounds",
            "/usr/share/color",
            "/usr/share/mime",
            "/usr/share/applications",
            "/usr/share/glib-2.0",
            "/usr/share/dbus-1",
            "/usr/share/X11",
            "/usr/share/terminfo",
            "/usr/share/perl",
            "/usr/share/perl5",
            "/usr/share/java",
            "/usr/share/ruby",
            "/usr/share/texmf",
            "/usr/share/texlive",
            "/usr/share/vim",
            "/usr/share/emacs",
            "/usr/share/nano",
            "/usr/share/gitweb",
            "/var/cache/apt",
            "/var/cache/yum",
            "/var/cache/dnf",
            "/var/cache/pacman",
            "/var/cache/fontconfig",
            "/var/cache/man",
            "/var/cache/ldconfig",
            "/var/cache/debconf",
            "/var/lib/dpkg",
            "/var/lib/apt",
            "/var/lib/rpm",
            "/var/lib/pacman",
            "/var/lib/systemd",
            "/var/lib/dbus",
            "/var/lib/polkit-1",
            "/var/lib/mlocate",
            "/var/lib/plocate",
            "/etc/ssl/certs",
        ],
    ),
    (
        "DiscardOracleVendorDirsNested",
        &[
            "/export/files/rdbms/admin",
            "/host/tmp/123/srvm/mesg",
            "/u01/app/ldap/mesg",
            "/export/network/tools/help",
            "/oracle/odbc/help",
            "/u01/oc4j/j2ee/home/OC4J_DBConsole_config",
            "/u01/oracle.ahf",
            "/u01/software_install/patches",
            "/u01/PatchBKP",
            "/u01/Patch_Bkp",
        ],
    ),
    (
        "DiscardLanguageRuntimePaths",
        &[
            "/opt/py/lib/python3.11",
            "/opt/rb/lib/ruby/3.1.0",
            "/opt/app/lib/perl5",
            "/opt/app/lib/jvm",
            "/opt/java/jre/lib",
            "/opt/jdk-17.0.2/lib",
            "/opt/node/lib/nodejs",
            "/home/u/go/pkg",
            "/opt/app/lib/php",
            "/usr/share/php8",
            "/opt/app/lib/R",
            "/opt/app/lib/erlang",
            "/u01/app/perl/lib/5.36.0",
        ],
    ),
    ("DiscardPackageMetadataDirs", &["/opt/app/foo.egg-info"]),
    (
        "DiscardContainerRuntimePaths",
        &[
            "/var/lib/docker/overlay2/3f9a/work",
            "/var/lib/docker/image",
            "/var/lib/containerd/io.containerd.content.v1.content",
            "/var/lib/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots/42/work",
        ],
    ),
    ("DiscardPythonDemoDirs", &["/opt/m2crypto/demo/smime"]),
    (
        "DiscardOracleInstallLibDirs",
        &[
            "/u01/db/rdbms/lib",
            "/u01/db/network/lib",
            "/u01/db/precomp/lib",
            "/u01/db/plsql/lib",
            "/u01/db/sqlplus/lib",
        ],
    ),
];

/// Directories that hold credentials: neither they nor any directory above may be pruned.
pub const WALKED: &[&str] = &[
    "/etc/ssl/private",
    "/root",
    "/var/log",
    "/var/www/html",
    "/var/backups",
    "/tmp/backup",
    "/var/tmp",
    "/home/u/.local/share/keyrings",
    "/home/u/.m2",
    "/home/u/.gradle",
    "/home/u/.cargo",
    "/home/u/.composer",
    "/home/u/.pub-cache",
    "/srv/app/.bundle",
    "/srv/app/.git/modules/a/b",
    "/srv/app/.git/info",
    "/srv/app/.hg",
    "/srv/app/.terraform",
    "/srv/app/vendor/acme/lib/src",
    "/srv/app/build",
    "/srv/app/dist/config",
    "/sysadmin",
    "/runbooks",
    "/procurement",
    "/var/lib/docker/overlay2/3f9a/diff/root",
    "/var/lib/docker/overlay2/3f9a/diff/usr/local/app",
    "/var/lib/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots/42/fs/etc",
    "/var/lib/lxc/web/rootfs/home",
];

/// A file read in full: the exact rules that report it and the exact value each content rule
/// named first in `rules` accepts.
pub struct Format {
    pub rules: &'static [&'static str],
    pub path: &'static str,
    pub body: String,
    pub value: String,
}

fn format(
    rules: &'static [&'static str],
    path: &'static str,
    before: &str,
    value: impl Into<String>,
    after: &str,
) -> Format {
    let value = value.into();
    Format {
        rules,
        path,
        body: [before, &value, after].concat(),
        value,
    }
}

#[must_use]
#[allow(clippy::too_many_lines, reason = "one table of rows")]
pub fn formats() -> Vec<Format> {
    const CLOUD: &[&str] = &["CloudKeyPatterns"];
    const CRED: &[&str] = &["CredentialPatterns"];
    const TOKEN: &[&str] = &["TokenPatterns"];
    const PREFIX: &[&str] = &["VendorPrefixTokens"];
    const KEYWORD: &[&str] = &["VendorKeywordSecrets"];
    const URL: &[&str] = &["ConnectionStrings"];
    const SQL: &[&str] = &["SqlAccountCreation"];
    const NET: &[&str] = &["NetworkCredentialPatterns"];
    const HASH: &[&str] = &["LinuxSecrets"];
    const SSH: &[&str] = &["LinuxMisconfigurations"];
    const SUDO: &[&str] = &["SudoersPrivesc"];
    const SECRET: &[&str] = &["KubernetesSecretManifests"];
    const KEY: &[&str] = &["CryptoPrivateKeys"];
    const TXT: &str = "/srv/app/settings.txt";
    const SH: &str = "/srv/app/deploy.sh";
    const YML: &str = "/srv/app/app.yml";
    let mut rows = vec![
        // cloud keys
        format(CLOUD, TXT, "id ", ["AS", "IA", &upper(16)].concat(), "\n"),
        format(
            &["CloudKeyPatterns", "CredentialPatterns"],
            "/srv/app/aws.json",
            "{\"aws_secret_access_key\": \"",
            alnum(40),
            "\"}",
        ),
        format(
            &["CloudKeyPatterns", "CredentialPatterns"],
            TXT,
            "aws_session_token=",
            b64(120),
            "\n",
        ),
        format(CLOUD, TXT, "\"private_key_id\": \"", hex(40), "\""),
        format(
            &["CloudKeyPatterns", "CredentialPatterns"],
            TXT,
            "\"refresh_token\": \"",
            ["1/", "/0", &alnum(40)].concat(),
            "\"",
        ),
        format(CLOUD, TXT, "sp ", ["abc8", "Q~", &alnum(34)].concat(), "\n"),
        format(
            CLOUD,
            TXT,
            "AccountName=acct;AccountKey=",
            [&alnum(86), "=="].concat(),
            ";EndpointSuffix=core.windows.net",
        ),
        format(
            CLOUD,
            TXT,
            "https://acct.blob.core.windows.net/c?sv=2022-11-02&sig=",
            [&alnum(44), "%3D"].concat(),
            "\n",
        ),
        format(
            CLOUD,
            TXT,
            "k ",
            ["sk_", "live_", &alnum(24)].concat(),
            "\n",
        ),
        format(
            CLOUD,
            TXT,
            "k \"",
            ["AI", "za", &alnum(34), "-"].concat(),
            "\"",
        ),
        format(CLOUD, TXT, "k ", ["dop", "_v1_", &hex(64)].concat(), "\n"),
        format(
            &["AzureIdentifiers"],
            TXT,
            "",
            ["AZURE_TENANT_ID=", &uuid()].concat(),
            "\n",
        ),
        // URLs
        format(
            URL,
            "/srv/app/Db.java",
            "\"jdbc:mysql://root:",
            "Hunter2xyz",
            "@db.internal:3306/x\"",
        ),
        format(
            URL,
            TXT,
            "url=postgresql://admin:",
            "hunter2",
            "@dbhost:5432/prod\n",
        ),
        format(
            URL,
            TXT,
            "url=redis://:",
            "Hunter2xyz",
            "@cache.internal/0\n",
        ),
        format(
            URL,
            TXT,
            "url=jdbc:oracle:thin:scott/",
            "T1gerPass",
            "@dbhost:1521:ORCL\n",
        ),
        // password and key assignments
        format(CRED, TXT, "DB_PASSWORD=", "admin", "\n"),
        format(CRED, TXT, "password = ", "banana_secret_1234567", "\n"),
        format(
            CRED,
            TXT,
            "DB_PASSWORD=",
            "R3alS3cret!x",
            " # TODO rotate\n",
        ),
        format(
            CRED,
            TXT,
            "db_password = ",
            "supersecret123;",
            " password_timeout = 30\n",
        ),
        format(
            CRED,
            TXT,
            "connection = DSN=MyDb;UID=admin;PWD=",
            "s3cret999;",
            "\n",
        ),
        format(
            CRED,
            TXT,
            "secret_key = \"",
            "dGhpcyBpcyBhIHNlY3JldA==",
            "\"\n",
        ),
        format(
            CRED,
            "/srv/app/config.mk",
            "PASSWORD ?= ",
            "Hunter2xyz",
            "\n",
        ),
        format(
            CRED,
            "/srv/app/a.php",
            "$db = ['password' => '",
            "Hunter2xyz",
            "'];",
        ),
        format(
            CRED,
            "/srv/app/a.php",
            "$cfg['blowfish_secret'] = '",
            alnum(32),
            "';",
        ),
        format(
            CRED,
            "/srv/app/a.php",
            "$user->password = \"",
            "longsecretval",
            "\";",
        ),
        format(
            CRED,
            "/srv/app/a.py",
            "os.environ[\"DB_PASSWORD\"] = \"",
            "hunter2hunter2",
            "\"\n",
        ),
        format(
            CRED,
            "/srv/app/app.json",
            "\"dbPassword\": \"",
            "Db5ecretPass",
            "\",",
        ),
        format(CRED, TXT, "$wgDBpassword = \"", "MwS3cretPass", "\";"),
        format(CRED, TXT, "adminPwd=", "Ad5ecretPass", "\n"),
        format(CRED, YML, "clientSecret: ", alnum(24), "\n"),
        format(CRED, YML, "api_key: ", alnum(20), " # example config\n"),
        format(CRED, YML, "- passphrase: ", "Pp5ecretPass", "\n"),
        format(
            CRED,
            "/srv/wiki/page.md",
            "* password = ",
            "Hunter2xyz99",
            "\n",
        ),
        format(
            CRED,
            SH,
            "java -Dpassword=",
            "Jv5ecretPass",
            " -jar app.jar\n",
        ),
        format(
            CRED,
            SH,
            "mysqldump -u root \\\n--password=",
            "Hunter2xyz99",
            " prod\n",
        ),
        format(
            CRED,
            "/srv/ansible/inventory.ini",
            "web01 ansible_ssh_pass=",
            "W3bD3pl0y!",
            "\n",
        ),
        format(
            CRED,
            "/home/u/.npmrc",
            "_auth=",
            "dXNlcjpQYXNzdzByZDEyMw==",
            "\n",
        ),
        format(
            CRED,
            "/home/u/.npmrc",
            "//registry.npmjs.org/:_authToken=",
            alnum(36),
            "\n",
        ),
        format(
            CRED,
            "/srv/ci/job.xml",
            "<password>",
            "D0ck3rR3g!Pr0d2024",
            "</password>",
        ),
        format(
            CRED,
            "/srv/ci/s.xml",
            "<master>",
            ["{", &alnum(24), "=}"].concat(),
            "</master>",
        ),
        format(
            CRED,
            "/srv/deploy/Autounattend.xml",
            "<AdministratorPassword>\n  <Value>",
            "Adm1nS3cret",
            "</Value>\n</AdministratorPassword>",
        ),
        format(
            CRED,
            "/var/www/wp-config.php",
            "define( 'DB_PASSWORD', '",
            "Wp5ecretPw",
            "' );",
        ),
        format(
            CRED,
            SH,
            "curl -H 'Authorization: Bearer ",
            alnum(32),
            "' https://api.corp\n",
        ),
        format(
            CRED,
            TXT,
            "Authorization: Basic ",
            "YWRtaW46cDRzc3cwcmQ=",
            "\n",
        ),
        format(
            CRED,
            SH,
            "mysql -h db.local -P3306 -u app -p",
            "R00tPass!",
            "\n",
        ),
        format(
            CRED,
            SH,
            "sshpass -p '",
            "Ss5ecretPw",
            "' ssh deploy@host\n",
        ),
        format(
            CRED,
            "/srv/app/a.ps1",
            "$c = ConvertTo-SecureString \"",
            "Ps5ecretPw!",
            "\" -AsPlainText -Force",
        ),
        format(
            &["ApiTokenAssignments"],
            YML,
            "myApiToken: ",
            alnum(20),
            "\n",
        ),
        format(
            &["ApiTokenAssignments"],
            TXT,
            "id ",
            ["s-s4", "t2ud-", &hex(64)].concat(),
            "\n",
        ),
        // private keys
        format(
            KEY,
            TXT,
            "",
            ["-----BEGIN ", "PRIVATE KEY-----"].concat(),
            "\nMIIE\n",
        ),
        format(
            KEY,
            TXT,
            "",
            ["-----BEGIN PGP ", "PRIVATE KEY BLOCK-----"].concat(),
            "\n\nlQ\n",
        ),
        format(KEY, TXT, "", "PuTTY-User-Key-File-2", ": ssh-rsa\n"),
        // hashes
        format(
            HASH,
            "/srv/export/users.txt",
            "alice:",
            yescrypt(),
            ":19000:0:99999:7:::\n",
        ),
        format(HASH, TXT, "hash ", yescrypt(), "\n"),
        format(
            HASH,
            TXT,
            "hash ",
            ["$6$rounds=5000$", &alnum(12), "$", &alnum(86)].concat(),
            "\n",
        ),
        format(HASH, TXT, "hash ", bcrypt(), "\n"),
        format(
            HASH,
            TXT,
            "hash ",
            [
                "$argon2id$v=19$m=65536,t=3,p=4$",
                &alnum(22),
                "$",
                &alnum(43),
            ]
            .concat(),
            "\n",
        ),
        // system configuration
        format(
            SUDO,
            "/srv/sudoers.bak",
            "",
            "deploy ALL=(ALL) NOPASSWD:",
            " /usr/sbin/apachectl\n",
        ),
        format(
            SUDO,
            "/srv/sudoers.bak",
            "",
            "%ops ALL=(ALL:ALL) NOPASSWD:",
            " ALL\n",
        ),
        format(
            SSH,
            SH,
            "ssh ",
            "-oStrictHostKeyChecking=no",
            " deploy@host\n",
        ),
        format(SSH, "/srv/ssh.txt", "  ", "StrictHostKeyChecking off", "\n"),
        format(
            SSH,
            SH,
            "scp -o ",
            "UserKnownHostsFile=/dev/null",
            " f host:\n",
        ),
        // network devices and curl
        format(
            NET,
            "/srv/sw1.txt",
            "hostname sw1\r\nenable secret 5 ",
            "$1$salt$abcdef12345678",
            "\r\n!\r\n",
        ),
        format(
            NET,
            "/srv/sw1.txt",
            "username admin privilege 15 secret 0 ",
            "Cisc0Adm1n",
            "\n",
        ),
        format(
            NET,
            "/srv/sw1.txt",
            "username admin password ",
            "cisco123",
            "\n",
        ),
        format(
            NET,
            "/srv/docs/help/router.txt",
            "snmp-server community ",
            "publicro",
            " RO\n",
        ),
        format(
            NET,
            SH,
            "curl -s -u admin:",
            "Hunter2xyz",
            " https://api.corp\n",
        ),
        // SQL
        format(
            SQL,
            "/dba/staff2023.sql",
            "ALTER USER system IDENTIFIED BY ",
            "Manager123",
            ";",
        ),
        format(
            SQL,
            "/dba/a.sql",
            "CREATE USER 'app'@'%' IDENTIFIED WITH mysql_native_password BY '",
            "S3cretPw",
            "';",
        ),
        format(
            SQL,
            "/dba/a.sql",
            "CREATE ROLE app LOGIN PASSWORD '",
            "Pg5ecret",
            "';",
        ),
        format(
            SQL,
            "/dba/a.sql",
            "CREATE LOGIN app WITH PASSWORD = N'",
            "Ms5ecret!",
            "';",
        ),
        // vendor tokens gated on a keyword; the value is the whole match
        format(
            &["VendorKeywordSecrets", "CredentialPatterns"],
            "/srv/app/a.json",
            "{\"",
            ["heroku_api_key\": \"", &uuid()].concat(),
            "\"}",
        ),
        format(
            KEYWORD,
            TXT,
            "",
            ["HUBSPOT_KEY := ", &uuid()].concat(),
            "\n",
        ),
        format(
            KEYWORD,
            TXT,
            "",
            ["algolia_admin = ", &hex(32)].concat(),
            "\n",
        ),
        format(
            KEYWORD,
            TXT,
            "",
            ["BUNDLE_ENTERPRISE__CONTRIBSYS__COM=", &hex(8), ":", &hex(8)].concat(),
            "\n",
        ),
        format(
            &["CredentialPatterns", "VendorKeywordSecrets"],
            TXT,
            "facebook_app_secret=",
            hex(32),
            "\n",
        ),
        format(
            KEYWORD,
            TXT,
            "",
            ["sumologic_access_id=su", &alnum(12)].concat(),
            "\n",
        ),
        format(
            KEYWORD,
            TXT,
            "",
            ["okta_token=00", &alnum(40)].concat(),
            "\n",
        ),
        format(
            &["CredentialPatterns", "VendorKeywordSecrets"],
            TXT,
            "octopus_api_key=",
            ["AP", "I-", &upper(26)].concat(),
            "\n",
        ),
        format(
            KEYWORD,
            TXT,
            "VAULT_",
            ["TOKEN=", "s.", &alnum(24)].concat(),
            "\n",
        ),
        format(
            KEYWORD,
            TXT,
            "",
            ["MAILCHIMP_KEY=", &hex(32), "-us14"].concat(),
            "\n",
        ),
        format(
            KEYWORD,
            TXT,
            "",
            ["scalingo_id=tk-", "us-", &alnum(30)].concat(),
            "\n",
        ),
        format(
            KEYWORD,
            TXT,
            "MAILGUN_KEY=",
            ["key", "-", &hex(32)].concat(),
            "\n",
        ),
        format(&["JwtTokens"], "/srv/docs/example.md", "jwt ", jwt(), "\n"),
        format(
            &["WireguardPrivateKey", "CredentialPatterns"],
            "/srv/vpn.txt",
            "[Interface]\nPrivateKey = ",
            wireguard_key(),
            "\n",
        ),
        // Kubernetes
        format(SECRET, TXT, "items:\n", "- kind: Secret", "\n"),
        format(SECRET, TXT, "v: 1\r\n", "kind: Secret", "\r\ndata: {}\r\n"),
        format(SECRET, TXT, "", "kind: 'Secret' # db creds", "\n"),
        format(SECRET, TXT, "{", "\"kind\": \"Secret\"", ", \"data\": {}}"),
        format(
            &["KubeconfigCredentials"],
            "/srv/clusters/prod.kubeconfig",
            "users:\n- user:\n    token: ",
            alnum(40),
            "\n",
        ),
    ];
    for token in [
        ["xo", "xb-", &alnum(24)].concat(),
        [
            "hooks.sl",
            "ack.com/services/T",
            &upper(9),
            "/B",
            &upper(9),
            "/",
            &alnum(24),
        ]
        .concat(),
        ["gh", "o_", &alnum(36)].concat(),
        ["gh", "s_", &alnum(36)].concat(),
        ["github", "_pat_", &alnum(22), "_", &alnum(59)].concat(),
        ["gl", "pat-", &alnum(20)].concat(),
        ["gl", "rt-", &alnum(20)].concat(),
        ["disc", "ord.com/api/webhooks/1234/", &alnum(30)].concat(),
        ["S", "G.", &alnum(22), ".", &alnum(42), "-"].concat(),
        ["np", "m_", &alnum(36)].concat(),
        ["py", "pi-AgE", &alnum(50)].concat(),
        ["sk", "-proj-", &alnum(40)].concat(),
        ["sk", "-ant-", &alnum(40)].concat(),
        ["h", "f_", &alnum(34)].concat(),
        ["hv", "b.", &alnum(24)].concat(),
        ["sh", "pat_", &hex(32)].concat(),
        ["dckr", "_pat_", &alnum(27)].concat(),
        ["123456789", ":AA", &alnum(32), "-"].concat(),
    ] {
        rows.push(format(TOKEN, TXT, "t ", token, " next\n"));
    }
    for token in [
        ["fo", "1_", &alnum(40)].concat(),
        ["FlyV1 ", "fm2_", &alnum(30)].concat(),
        ["ops", "_eyJ", &alnum(60)].concat(),
        ["sha", "256~", &alnum(43)].concat(),
        ["sq0", "csp-", &alnum(22)].concat(),
        ["EA", "AA", &alnum(60)].concat(),
        ["AGE-SECRET", "-KEY-1", &upper(58)].concat(),
        ["da", "pi", &hex(32), "-2"].concat(),
        ["S", "K", &hex(32)].concat(),
        ["LT", "AI", &alnum(20)].concat(),
        [&alnum(14), ".atl", "asv1.", &alnum(60)].concat(),
    ] {
        rows.push(format(PREFIX, TXT, "t ", token, "\n"));
    }
    for (path, comment) in [
        ("/srv/app/.conf", "#"),
        ("/srv/app/app.ini", ";"),
        ("/srv/app/app.properties", "!"),
    ] {
        for newline in ["\n", "\r\n", "\r"] {
            let before = [comment, " Database settings", newline, "password="].concat();
            rows.push(format(CRED, path, &before, "S3cr3tValue", newline));
        }
    }
    rows
}

#[derive(Debug, Clone, Copy)]
pub enum Fix {
    /// Replaces the only occurrence in the path or the body.
    Text(&'static str, &'static str),
    Mode(u32),
}

/// A path (and body) that almost matches `rule`. As written `rule` must not fire and exactly
/// `others` report it; with the one `fix` applied `rule` must fire.
#[derive(Debug, Clone)]
pub struct NearMiss {
    pub rule: &'static str,
    pub path: &'static str,
    pub mode: u32,
    pub body: String,
    pub others: &'static [&'static str],
    pub fix: Fix,
}

fn near(
    rule: &'static str,
    path: &'static str,
    body: impl Into<String>,
    from: &'static str,
    to: &'static str,
) -> NearMiss {
    NearMiss {
        rule,
        path,
        mode: 0o644,
        body: body.into(),
        others: &[],
        fix: Fix::Text(from, to),
    }
}

impl NearMiss {
    fn also(mut self, others: &'static [&'static str]) -> Self {
        self.others = others;
        self
    }
}

/// Names, directories and exports: rule, path, and the edit that makes it match.
const NEAR_NAMES: &[(&str, &str, &str, &str)] = &[
    ("SshPrivateKeys", "/home/u/.ssh/id_rsa.pub", ".pub", ""),
    ("KeePassDatabases", "/srv/db.kdbx.md", ".md", ""),
    ("ShadowFiles", "/etc/shadow.conf", ".conf", ""),
    (
        "VaultTokenFiles",
        "/home/u/vault-token",
        "/vault",
        "/.vault",
    ),
    (
        "CloudCredentialPaths",
        "/home/u/aws/credentials",
        "/aws",
        "/.aws",
    ),
    (
        "CloudCredentialPaths",
        "/home/u/.gcp/service.json",
        ".gcp/service",
        ".azure/accessTokens",
    ),
    ("DiskImageExtensions", "/srv/vm/build.vmx", ".vmx", ".vmdk"),
    ("DatabaseFileExtensions", "/srv/db/app.mdx", ".mdx", ".mdf"),
    (
        "LuksKeyFiles",
        "/srv/docs/luks_keyslot_notes.md",
        "slot_notes",
        "",
    ),
    (
        "LuksKeyFiles",
        "/srv/docs/luks-key-rotation.txt",
        "-rotation",
        "",
    ),
    ("PuttyKeys", "/home/u/mykey.ppk.txt", ".txt", ""),
    (
        "PasswordManagerExtensions",
        "/home/u/vault.psafe",
        ".psafe",
        ".psafe3",
    ),
    (
        "NetworkDeviceConfigs",
        "/srv/running-config.txt",
        ".txt",
        "",
    ),
    ("WindowsHashFiles", "/srv/ad/ntds.dit.md", ".md", ""),
    ("CyberArkPamFiles", "/srv/pam/server.keys", ".keys", ".key"),
    (
        "DockerConfigPaths",
        "/home/u/docker/config.json",
        "/docker",
        "/.docker",
    ),
    ("JavaKeyStoreExtensions", "/srv/app/app.p7", ".p7", ".p8"),
    (
        "MacOsKeychainFiles",
        "/srv/u/login.keychain.plist",
        ".plist",
        "",
    ),
    (
        "ConsulTokenFiles",
        "/home/u/consul-token",
        "/consul",
        "/.consul",
    ),
    (
        "GnupgPrivateKeyrings",
        "/home/u/.gnupg/pubring.gpg",
        "pub",
        "sec",
    ),
    ("KerberosKeytab", "/etc/krb5.keytabs", "tabs", "tab"),
    ("EnvFiles", "/srv/app/dotenv", "dotenv", ".env"),
    (
        "TerraformState",
        "/srv/infra/terraform.tfstate.md",
        ".md",
        "",
    ),
    ("HistoryFiles", "/home/u/bash_history", "/bash", "/.bash"),
    ("CloudStorageCredFiles", "/home/u/s3cfg", "/s3", "/.s3"),
    ("RcloneConfig", "/srv/rclone.yaml", ".yaml", ".conf"),
    (
        "AppCredentialPaths",
        "/home/u/m2/settings.xml",
        "/m2",
        "/.m2",
    ),
    ("PasswordFiles", "/srv/docs/passwords.md", ".md", ".txt"),
    (
        "VaultPasswordFiles",
        "/srv/docs/vault-password-policy.md",
        "-policy.md",
        "",
    ),
    (
        "VaultPasswordFiles",
        "/srv/src/vault_passwords_test.go",
        "s_test.go",
        "",
    ),
    (
        "VaultPasswordFiles",
        "/srv/vault/vault_passthrough.hcl",
        "through.hcl",
        "",
    ),
    (
        "WebAuthFiles",
        "/var/www/htpasswd",
        "/htpasswd",
        "/.htpasswd",
    ),
    ("DbCredentialFiles", "/etc/mysql/my.cnf", "/my.", "/.my."),
    (
        "CiCdCredentials",
        "/srv/jenkins/credentials.xsd",
        ".xsd",
        ".xml",
    ),
    (
        "JenkinsSecrets",
        "/srv/jenkins/hudson.util.Secret",
        "/hudson",
        "/secrets/hudson",
    ),
    (
        "DeploymentConfigs",
        "/srv/deploy/unattend.md",
        ".md",
        ".xml",
    ),
    (
        "PrivateKeyContainers",
        "/srv/tls/bundle.p7b",
        ".p7b",
        ".p12",
    ),
    ("RemoteAccessConfigs", "/srv/u/mobaxterm.ini.md", ".md", ""),
    ("VpnConfigFiles", "/srv/vpn/office.vpn", ".vpn", ".ovpn"),
    ("WireguardConfigs", "/srv/vpn/wg.conf", "wg.", "wg0."),
    (
        "WireguardConfigs",
        "/etc/nginx/office.conf",
        "nginx",
        "wireguard",
    ),
    (
        "WebAppSecretConfigs",
        "/var/www/wp-config-sample.php",
        "-sample",
        "",
    ),
    (
        "PackageManagerAuthFiles",
        "/home/u/npmrc",
        "/npmrc",
        "/.npmrc",
    ),
    ("SshCustomKeyNames", "/srv/deploy_keys", "keys", "key"),
    (
        "DiagnosticSecretFiles",
        "/home/u/netrc",
        "/netrc",
        "/.netrc",
    ),
    ("KerberosCache", "/home/u/krb5cc.md", ".md", ""),
    (
        "KubernetesConfigs",
        "/opt/oracle/admin.conf",
        "oracle",
        "kubernetes",
    ),
    ("CyberArkCredFiles", "/srv/pam/admin.creds", "creds", "cred"),
    ("LogFileExtensions", "/var/log/app.logs", ".logs", ".log"),
    ("TempFileExtensions", "/srv/app/page.tmpl", ".tmpl", ".tmp"),
    ("CoreDumpFiles", "/srv/app/core.js", ".js", ".4410"),
    ("PacketCaptures", "/srv/net/eth0.pcap.md", ".md", ""),
    ("RdpFiles", "/srv/u/prod.rdpx", ".rdpx", ".rdp"),
    ("MemoryDumpsYellow", "/srv/crash/app.dmp.txt", ".txt", ""),
    ("SshInfoFiles", "/srv/docs/known_hosts.md", ".md", ""),
    ("GenericDatabaseFiles", "/srv/app/app.dbx", ".dbx", ".db"),
    (
        "WebAccessControlFiles",
        "/var/www/htaccess",
        "/htaccess",
        "/.htaccess",
    ),
    ("KeyFileExtensions", "/srv/docs/host.keys", ".keys", ".key"),
    (
        "GenericSecretsFiles",
        "/srv/docs/secrets.md",
        ".md",
        ".yaml",
    ),
    ("CloudConfigPaths", "/home/u/aws/config", "/aws", "/.aws"),
    (
        "WindowsRegistryHiveNames",
        "/srv/loot/security.txt",
        ".txt",
        "",
    ),
    (
        "CiscoConfigBackups",
        "/srv/net/router1-config",
        "-config",
        "-confg",
    ),
    (
        "HighValueArchiveNames",
        "/srv/share/credits.pdf",
        "credits",
        "creds",
    ),
    (
        "HighValueArchiveNames",
        "/srv/share/incredible-photos.zip",
        "incredible",
        "cred",
    ),
    (
        "HighValueArchiveNames",
        "/srv/share/accredited.pdf",
        "accredited",
        "credentials",
    ),
    ("ReadmeFiles", "/srv/app/areadme.md", "areadme", "readme"),
    ("TodoFiles", "/srv/app/release-notes.txt", "release-", ""),
    (
        "ChangelogFiles",
        "/srv/docs/prehistory.md",
        "prehistory",
        "history",
    ),
    (
        "LicenseFiles",
        "/srv/docs/unlicensed.txt",
        "unlicensed",
        "license",
    ),
    ("MakefileFiles", "/srv/app/Makefile.am", ".am", ""),
    ("EnvTemplateFiles", "/srv/app/.env.md", ".md", ".sample"),
    // directories
    ("DiscardBoringDirs", "/srv/venvs", "venvs", "venv"),
    (
        "DiscardToolCacheChildren",
        "/srv/app/.git/modules",
        "modules",
        "objects",
    ),
    (
        "DiscardToolCacheChildren",
        "/srv/app/vendor/acme/lib/src",
        "/src",
        "/tests",
    ),
    (
        "DiscardToolCacheChildren",
        "/home/u/.local/share/keyrings",
        "keyrings",
        "Trash",
    ),
    (
        "DiscardOracleVendorDirs",
        "/u01/OPatches",
        "OPatches",
        "OPatch",
    ),
    ("DiscardLinuxSystemRoots", "/devops", "devops", "dev"),
    ("DiscardLinuxSystemRoots", "/srv/dev", "/srv", ""),
    (
        "DiscardLinuxSystemRoots",
        "/usr/local/google",
        "google",
        "go",
    ),
    (
        "DiscardLinuxSystemRoots",
        "/tmp/ssh-XXXXabcd",
        "ssh-XXXXabcd",
        ".X11-unix",
    ),
    (
        "DiscardContainerRootfsSystemDirs",
        "/var/lib/docker/overlay2/3f9a/diff/etc",
        "/etc",
        "/bin",
    ),
    (
        "DiscardLinuxSystemPathsNested",
        "/etc/ssl/private",
        "private",
        "certs",
    ),
    (
        "DiscardLinuxSystemPathsNested",
        "/var/lib/aptly",
        "aptly",
        "apt",
    ),
    (
        "DiscardLinuxSystemPathsNested",
        "/srv/man/mandatory",
        "mandatory",
        "man1",
    ),
    (
        "DiscardOracleVendorDirsNested",
        "/srv/rdbms/administration",
        "istration",
        "",
    ),
    (
        "DiscardLanguageRuntimePaths",
        "/usr/share/phpmyadmin",
        "phpmyadmin",
        "php",
    ),
    ("DiscardLanguageRuntimePaths", "/opt/app/lib/Rx", "Rx", "R"),
    (
        "DiscardLanguageRuntimePaths",
        "/home/u/go/src",
        "src",
        "pkg",
    ),
    (
        "DiscardPackageMetadataDirs",
        "/opt/app/foo.dist-information",
        "information",
        "info",
    ),
    (
        "DiscardContainerRuntimePaths",
        "/var/lib/docker/overlay2/3f9a/diff",
        "diff",
        "merged",
    ),
    (
        "DiscardPythonDemoDirs",
        "/opt/m2crypto/demo/x509",
        "x509",
        "rsa",
    ),
    (
        "DiscardOracleInstallLibDirs",
        "/u01/db/network/admin",
        "admin",
        "lib",
    ),
    ("InterestingSshDir", "/home/u/ssh", "/ssh", "/.ssh"),
    ("InterestingAwsDir", "/home/u/aws", "/aws", "/.aws"),
    ("InterestingKubeDir", "/home/u/kube", "/kube", "/.kube"),
    ("InterestingGnupgDir", "/home/u/gnupg", "/gnupg", "/.gnupg"),
    ("InterestingPkiDir", "/home/u/pki", "/pki", "/.pki"),
    (
        "InterestingPasswordStoreDir",
        "/home/u/password-store",
        "/password",
        "/.password",
    ),
    // exports
    ("DiscardBoringExports", "/var/log", "log", "cache"),
    ("DiscardBoringExports", "/devops", "devops", "dev"),
    (
        "DiscardSnapshotExports",
        "/srv/snapshots",
        "/snap",
        "/.snap",
    ),
    (
        "DiscardSnapshotExports",
        "/srv/.snapshotter",
        "shotter",
        "shot",
    ),
    ("InterestingExports", "/srv/app", "/app", ""),
];

/// Files a name Discard almost hides; the key in each must still be found.
const NEAR_DISCARDS: &[(&str, &str, &str, &str)] = &[
    (
        "DiscardMediaExtensions",
        "/srv/app/logo.png.txt",
        ".txt",
        "",
    ),
    ("DiscardBinaryExtensions", "/etc/ld.so.conf", ".conf", ""),
    ("DiscardHeaderFiles", "/srv/src/main.hs", ".hs", ".h"),
    ("DiscardLocalizationFiles", "/srv/app/de.pot", ".pot", ".po"),
    (
        "DiscardMinifiedFiles",
        "/srv/app/network.map",
        "network",
        "app.js",
    ),
    (
        "DiscardArchiveExtensions",
        "/srv/dist/release.tar.gz.asc",
        ".asc",
        "",
    ),
    (
        "DiscardDocumentExtensions",
        "/srv/docs/report.docx",
        ".docx",
        ".pdf",
    ),
    (
        "DiscardExecutableExtensions",
        "/srv/app/setup.exe.config",
        ".config",
        "",
    ),
    (
        "DiscardSerializedDataExtensions",
        "/srv/app/data.arrows",
        ".arrows",
        ".arrow",
    ),
    (
        "DiscardNoisyConfigFiles",
        "/srv/app/package.json5",
        ".json5",
        ".json",
    ),
    (
        "DiscardOracleProductExtensions",
        "/srv/mail/invoice.msg",
        ".msg",
        ".trc",
    ),
    (
        "DiscardOracleProductExtensions",
        "/srv/app/config.mk",
        ".mk",
        ".plb",
    ),
    (
        "DiscardDocFormatExtensions",
        "/srv/app/module.rst",
        ".rst",
        ".pod",
    ),
];

#[must_use]
#[allow(clippy::too_many_lines, reason = "one table of rows")]
pub fn near_misses() -> Vec<NearMiss> {
    const TXT: &str = "/srv/app/settings.txt";
    const SQL: &str = "/dba/setup.sql";
    const CRED: &str = "CredentialPatterns";
    const PASSWORD: &str = "password = Hunter2xyz99\n";
    let mut rows: Vec<NearMiss> = NEAR_NAMES
        .iter()
        .map(|&(rule, path, from, to)| near(rule, path, "nothing to see\n", from, to))
        .collect();
    rows.extend(NEAR_DISCARDS.iter().map(|&(rule, path, from, to)| {
        near(rule, path, pem("RSA ", 4), from, to).also(&["CryptoPrivateKeys"])
    }));
    rows.extend(
        [
            ("WorldWritableFiles", 0o664, 0o666),
            ("SuidBinaries", 0o4644, 0o4755),
            ("SgidBinaries", 0o2644, 0o2755),
        ]
        .map(|(rule, mode, fixed)| NearMiss {
            mode,
            fix: Fix::Mode(fixed),
            ..near(rule, "/srv/app/data", "nothing to see\n", "", "")
        }),
    );
    // Placeholders, references and look-alike keys around a password.
    rows.extend(
        [
            ("password=changeme\n", "changeme", "Hunter2xyz99"),
            ("password=your_password\n", "your_password", "Hunter2xyz99"),
            (
                "api_key = your_api_token_value\n",
                "your_api_token_value",
                "Zk4Rt9Lm2Vx7Bn5q",
            ),
            ("password=********\n", "********", "Hunter2xyz99"),
            ("password = none\n", "none", "nonesuch"),
            (
                "password=${DB_PASSWORD}\n",
                "${DB_PASSWORD}",
                "Hunter2xyz99",
            ),
            ("PWD=$(cat /run/pw)\n", "$(cat /run/pw)", "Hunter2xyz99"),
            (
                "password={{vault_password}}\n",
                "{{vault_password}}",
                "Hunter2xyz99",
            ),
            (
                "password = <your password here>\n",
                "<your password here>",
                "Hunter2xyz99",
            ),
            (
                "password = os.environ['PW']\n",
                "os.environ['PW']",
                "Hunter2xyz99",
            ),
            (
                "$password = $_POST['pw'];\n",
                "$_POST['pw']",
                "'Hunter2xyz99'",
            ),
            ("db_password: !vault |\n", "!vault |", "Hunter2xyz99"),
            ("  password: string;\n", "string;", "Hunter2xyz99;"),
            (
                "    password: Option<String>,\n",
                "Option<String>",
                "Hunter2xyz99",
            ),
            ("PWD=/var/lib/jenkins/prod\n", "/var", "var"),
            ("passwd: files ldap\n", "files", "Hunter2x"),
            ("# password = Hunter2xyz99\n", "# ", ""),
            ("grep -Po password=Hunter2xyz99 f\n", "grep -Po", "echo"),
            ("OLDPWD=Hunter2xyz99\n", "OLDPWD", "OLD_PWD"),
            ("bypass = Hunter2xyz99\n", "bypass", "by_pass"),
            ("passport: Hunter2xyz99\n", "passport", "pass"),
            ("compass = Hunter2xyz99\n", "compass", "com_pass"),
            ("password_timeout = 30000\n", "_timeout", ""),
            (
                "secretName: prod-db-tls-cert-1234\n",
                "secretName",
                "secret",
            ),
            (
                "The bearer of bad news-arrived-very-late\n",
                " of bad ",
                " ",
            ),
            ("mysql -u root -p -h db.local\n", "-p ", "-pR00tPass! "),
            ("mysql -h db.local -P3306 -u app\n", "-P3306", "-p3306"),
            (
                "define( 'AUTH_KEY', 'put your unique phrase here' );",
                "put your unique phrase here",
                "Wp5ecretPw",
            ),
            (
                "<AdministratorPassword>\n<Value></Value>",
                "<Value>",
                "<Value>Adm1nS3cret",
            ),
        ]
        .map(|(body, from, to)| near(CRED, TXT, body, from, to)),
    );
    // Vendor files whose text looks like an assignment.
    rows.extend(
        [
            ("/srv/mesg/chksund.msg", ".msg", ".txt"),
            ("/opt/oracle/perl/man/man3/DBI.3", "perl/man", "perl/doc"),
            ("/u01/perl/lib/5.36/Net.txt", "/perl/lib", "/perl/etc"),
            ("/u01/network/tools/help/a.txt", "help", "conf"),
            ("/u01/oracle.ahf/a.txt", "oracle.ahf", "oracle"),
            ("/u01/software_install/patches/a.txt", "patches", "notes"),
            ("/u01/apex/builder/stuff.sql", "builder", "data"),
            ("/dba/f4550.sql", "f4550", "conf2024"),
            ("/dba/pages/p101.sql", "p101", "page101"),
            ("/srv/ansible/nsswitch.conf.j2", "nsswitch", "app"),
        ]
        .map(|(path, from, to)| near(CRED, path, PASSWORD, from, to)),
    );
    // A key or hash that is one character short: the fix completes it.
    rows.extend([
        near(
            "CloudKeyPatterns",
            TXT,
            ["AK", "IA", &upper(15), "~"].concat(),
            "~",
            "Q",
        ),
        near(
            "CloudKeyPatterns",
            TXT,
            ["AI", "za", &alnum(34), "~"].concat(),
            "~",
            "Z",
        ),
        near(
            "CloudKeyPatterns",
            TXT,
            ["sk_", "test_", &alnum(19), "~"].concat(),
            "~",
            "Z",
        ),
        near(
            "LinuxSecrets",
            TXT,
            ["$2a$12$", &alnum(52), "~"].concat(),
            "~",
            "Z",
        ),
        near(
            "LinuxSecrets",
            TXT,
            ["$y$j9T$", &alnum(22), "$", &alnum(42), "~"].concat(),
            "~",
            "Z",
        ),
        near(
            "TokenPatterns",
            TXT,
            ["gh", "p_", &alnum(35), "~"].concat(),
            "~",
            "Z",
        ),
        near(
            "TokenPatterns",
            TXT,
            ["S", "G.", &alnum(22), ".", &alnum(42), "~"].concat(),
            "~",
            "Z",
        ),
        near(
            "VendorPrefixTokens",
            TXT,
            ["da", "pi", &hex(31), "~"].concat(),
            "~",
            "a",
        ),
        near(
            "VendorPrefixTokens",
            TXT,
            ["S", "K", &hex(31), "~"].concat(),
            "~",
            "a",
        ),
    ]);
    rows.extend([
        near(
            "CloudKeyPatterns",
            TXT,
            ["AK", "IA", "IOSFODNN7EXAMPLE\n"].concat(),
            "EXAMPLE",
            "QEGRTBH",
        ),
        near(
            "AzureIdentifiers",
            TXT,
            format!("azure_region_id={}\n", uuid()),
            "region",
            "tenant",
        ),
        near(
            "GcpServiceAccountStructure",
            "/srv/app/sa.json",
            "{\"type\": \"authorized_user\"}",
            "authorized_user",
            "service_account",
        ),
        near(
            "ConnectionStrings",
            TXT,
            "ldap://%s:%d.\n",
            "%s:%d.",
            "cn:Hunter2x@ldap.corp",
        ),
        near(
            "ConnectionStrings",
            TXT,
            "postgresql://admin@db:5432/x\n",
            "admin",
            "admin:hunter2",
        ),
        near(
            "ConnectionStrings",
            TXT,
            "amqp://svc:${AMQP_PW}@mq.corp\n",
            "${AMQP_PW}",
            "Hunter2xyz",
        ),
        near(
            "ConnectionStrings",
            TXT,
            "ftp://u:Hunter2x@ftp.example.com\n",
            "example",
            "corp",
        ),
        near(
            "ConnectionStrings",
            TXT,
            "ftp://u:password@ftp.corp\n",
            ":password",
            ":Hunter2x",
        ),
        near(
            "ConnectionStrings",
            TXT,
            "# ftp://u:Hunter2x@ftp.corp\n",
            "# ",
            "",
        ),
        near(
            "ConnectionStrings",
            TXT,
            "jdbc:oracle:thin:@db.corp:1521:ORCL\n",
            "thin:",
            "thin:scott/T1gerPass",
        ),
        near(
            "ConnectionStrings",
            "/oracle/odbc/help/us/a.txt",
            "ftp://u:Hunter2x@ftp.corp\n",
            "help",
            "conf",
        ),
        near(
            "CryptoPrivateKeys",
            TXT,
            "-----BEGIN RSA PUBLIC KEY-----\n",
            "PUBLIC",
            "PRIVATE",
        ),
        near(
            "CryptoPrivateKeys",
            "/usr/share/doc/x/k.txt",
            pem("RSA ", 4),
            "usr/share",
            "srv",
        ),
        near(
            "CryptoPrivateKeys",
            "/opt/site-packages/m2/tests/k.txt",
            pem("RSA ", 4),
            "tests",
            "conf",
        ),
        near(
            "CryptoPrivateKeys",
            "/srv/gems/openssl/test/k.txt",
            pem("RSA ", 4),
            "/test",
            "/etc",
        ),
        near(
            "CryptoPrivateKeys",
            "/srv/go/pkg/mod/x/testdata/k.txt",
            pem("RSA ", 4),
            "testdata",
            "data",
        ),
        near(
            "CryptoEncryptedKeys",
            TXT,
            "-----BEGIN ENCRYPTED MESSAGE-----\n",
            "MESSAGE",
            "PRIVATE KEY",
        ),
        near(
            "CertificateFiles",
            "/srv/tls/a.txt",
            pem("CERTIFICATE", 4),
            ".txt",
            ".crt",
        ),
        near(
            "CryptoCertificates",
            "/srv/tls/a.txt",
            pem("CERTIFICATE", 4),
            ".txt",
            ".pem",
        ),
        near(
            "CryptoCertificates",
            "/srv/tls/req.pem",
            "-----BEGIN CERTIFICATE REQUEST-----\n",
            " REQUEST",
            "",
        ),
        near(
            "AnsibleVaultBlobs",
            TXT,
            "$ANSIBLE_VAULT;1.0;AES\n",
            ";AES",
            ";AES256",
        ),
        near(
            "KubeconfigCredentials",
            "/srv/app/cluster.yaml",
            format!("users:\n- user:\n    client-key-data: {}\n", b64(64)),
            "cluster.yaml",
            "kubeconfig",
        ),
        near(
            "KubeconfigCredentials",
            "/home/u/.kube/config",
            "users:\n- user:\n    token: ${KUBE_TOKEN_FROM_THE_ENVIRONMENT}\n",
            "${KUBE_TOKEN_FROM_THE_ENVIRONMENT}",
            "kubeadm7Token8Value9Zx12",
        ),
        near(
            "KubernetesSecretManifests",
            TXT,
            "kind: SecretStore\n",
            "Store",
            "",
        ),
        near(
            "KubernetesSecretManifests",
            TXT,
            "kind: SealedSecret\n",
            "Sealed",
            "",
        ),
        near(
            "KubernetesSecretManifests",
            TXT,
            "secretKind: Secret\n",
            "secretKind",
            "kind",
        ),
        near(
            "KubernetesSecretManifests",
            TXT,
            "# kind: Secret\n",
            "# ",
            "",
        ),
        near(
            "KubernetesSecretManifests",
            TXT,
            "\"kind\": \"SecretProviderClass\"",
            "ProviderClass",
            "",
        ),
        near(
            "LinuxSecrets",
            "/u01/diag/rdbms/x/trace/a.txt",
            format!("{}\n", bcrypt()),
            "trace",
            "data",
        ),
        near("LinuxSecrets", TXT, format!("# {}\n", bcrypt()), "# ", ""),
        near(
            "SudoersPrivesc",
            TXT,
            "ubuntu ALL=(ALL) PASSWD:ALL\n",
            " PASSWD",
            " NOPASSWD",
        ),
        near(
            "SudoersPrivesc",
            TXT,
            "# %wheel ALL=(ALL) NOPASSWD: ALL\n",
            "# ",
            "",
        ),
        near(
            "LinuxMisconfigurations",
            TXT,
            "StrictHostKeyChecking accept-new\n",
            "accept-new",
            "no",
        ),
        near(
            "LinuxMisconfigurations",
            TXT,
            "UserKnownHostsFile ~/.ssh/known_hosts\n",
            "~/.ssh/known_hosts",
            "/dev/null",
        ),
        near(
            "WireguardPrivateKey",
            "/etc/wireguard/wg1.conf",
            format!("PrivateKey = {}B=\n", alnum(42)),
            "B=",
            "A=",
        )
        .also(&["CredentialPatterns"]),
        near(
            "WireguardPrivateKey",
            "/etc/wireguard/wg1.conf",
            format!("PublicKey = {}\n", wireguard_key()),
            "Public",
            "Private",
        ),
        near("WindowsRegistryHive", "/srv/loot/SAM", "#regf\n", "#", ""),
        near(
            "WindowsRegistryHive",
            "/srv/loot/blob.txt",
            "regf\n",
            "blob.txt",
            "SAM",
        ),
        near("MemoryDumpsBlack", "/srv/crash/lsass2.dmp", "x\n", "2", "")
            .also(&["MemoryDumpsYellow"]),
        near("EnvFiles", "/srv/app/.env.example", "A=1\n", ".example", "")
            .also(&["EnvTemplateFiles"]),
        near(
            "NetworkCredentialPatterns",
            TXT,
            "curl -u admin:$API_PASSWORD https://api.corp\n",
            "$API_PASSWORD",
            "Hunter2xyz",
        ),
        near(
            "NetworkCredentialPatterns",
            TXT,
            "Enable password authentication for the listener\n",
            " for the listener",
            "",
        ),
        near(
            "NetworkCredentialPatterns",
            "/srv/docs/router.htm",
            "enable secret 0 Cisc0Adm1n\n",
            ".htm",
            ".txt",
        ),
        near(
            "NetworkCredentialPatterns",
            "/u01/network/tools/help/a.txt",
            "enable secret 0 Cisc0Adm1n\n",
            "help",
            "conf",
        ),
        near(
            "SqlAccountCreation",
            SQL,
            "CREATE USER app;",
            ";",
            " IDENTIFIED BY Hunter2x;",
        ),
        near(
            "SqlAccountCreation",
            SQL,
            "ALTER USER a IDENTIFIED BY &&app_pw;",
            "&&app_pw",
            "Hunter2x",
        ),
        near(
            "SqlAccountCreation",
            SQL,
            "ALTER USER a IDENTIFIED BY :pass;",
            ":pass",
            "Hunter2x",
        ),
        near(
            "SqlAccountCreation",
            SQL,
            "ALTER USER a IDENTIFIED BY \"${EP}\";",
            "${EP}",
            "Hunter2x",
        ),
        near(
            "SqlAccountCreation",
            SQL,
            "ALTER USER a IDENTIFIED BY password;",
            "password",
            "Hunter2x",
        ),
        near(
            "SqlAccountCreation",
            SQL,
            "-- USER a IDENTIFIED BY Hunter2x;",
            "-- ",
            "",
        ),
        near(
            "SqlAccountCreation",
            "/u01/apex/f4550.sql",
            "ALTER USER a IDENTIFIED BY Hunter2x;",
            "f4550",
            "staff2023",
        ),
        near(
            "SqlAccountCreation",
            "/u01/rdbms/admin/catalog.sql",
            "ALTER USER a IDENTIFIED BY Hunter2x;",
            "catalog",
            "users",
        ),
        near(
            "TokenPatterns",
            TXT,
            "raise Error(MSG.ERROR_CONNECTION_REFUSED_TIMEOUT)\n",
            "MSG.ERROR_CONNECTION_REFUSED_TIMEOUT",
            "123456789:AAaB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1yZa",
        ),
        near(
            "TokenPatterns",
            TXT,
            ["py", "pi-cache", &alnum(50), "\n"].concat(),
            "-cache",
            "-AgE",
        ),
        near(
            "TokenPatterns",
            TXT,
            ["xo", "xb-example-", &alnum(24)].concat(),
            "example",
            "1234567",
        ),
        near(
            "VendorPrefixTokens",
            "/home/u/key.txt",
            format!("ssh-rsa AAAAB3NzaC1yc2EAAA{} u@host\n", alnum(60)),
            "c2EAAA",
            "c2 EAAA",
        ),
        near(
            "VendorKeywordSecrets",
            TXT,
            format!("idempotency-key-{}\n", hex(32)),
            "idempotency-",
            "mailgun = ",
        ),
        near(
            "VendorKeywordSecrets",
            TXT,
            format!("release_id: {}\n", uuid()),
            "release",
            "heroku",
        ),
        near(
            "JwtTokens",
            TXT,
            format!("t {}\n", jwt_io_sample()),
            "eyJzdWIiOiIxMjM0",
            "eyJzdWIiOiI5OTk0",
        ),
        near(
            "ApiTokenAssignments",
            TXT,
            "api_token = your_token_value\n",
            "your_token_value",
            "Zk4Rt9Lm2Vx7Bn5q",
        ),
        near(
            "ApiTokenAssignments",
            TXT,
            "api_token_path = Zk4Rt9Lm2Vx7Bn5q\n",
            "_path",
            "",
        ),
    ]);
    // The remaining exclusions, one value or path each.
    rows.extend(
        [
            (
                "ConnectionStrings",
                "ftp://u:your_pass@ftp.corp\n",
                "your_pass",
                "Hunter2x",
            ),
            (
                "SudoersPrivesc",
                "-- ubuntu ALL=(ALL) NOPASSWD:ALL\n",
                "-- ",
                "",
            ),
            (
                "LinuxMisconfigurations",
                "# StrictHostKeyChecking no\n",
                "# ",
                "",
            ),
            (
                "NetworkCredentialPatterns",
                "snmp-server community example\n",
                "example",
                "corpro",
            ),
            (
                "NetworkCredentialPatterns",
                "# curl -u a:Hunter2x https://x\n",
                "# ",
                "",
            ),
            (
                "SqlAccountCreation",
                "USER a IDENTIFIED BY my_example_pw;",
                "my_example_pw",
                "Hunter2x",
            ),
            (
                "ApiTokenAssignments",
                "api_token = insert_here;\n",
                "insert_here",
                "Zk4Rt9Lm2Vx7Bn5q",
            ),
            (
                "ApiTokenAssignments",
                "api_token = your_api_token_value\n",
                "your_api_token_value",
                "Zk4Rt9Lm2Vx7Bn5q",
            ),
            (
                "ApiTokenAssignments",
                "api_token = an-example-token\n",
                "example",
                "actual",
            ),
            (
                "ApiTokenAssignments",
                "api_token = $API_TOKEN_FROM_ENV\n",
                "$",
                "",
            ),
            (
                "ApiTokenAssignments",
                "api_token = {{vault_api_key}}\n",
                "{{",
                "",
            ),
            (
                "ApiTokenAssignments",
                "api_token = os.getenv(TOKEN_NAME)\n",
                "os.getenv",
                "",
            ),
            (
                "ApiTokenAssignments",
                "# api_token = Zk4Rt9Lm2Vx7Bn5q\n",
                "# ",
                "",
            ),
        ]
        .map(|(rule, body, from, to)| near(rule, TXT, body, from, to)),
    );
    rows.extend(
        [
            ("/srv/docs/a.html", ".html", ".txt"),
            ("/u01/perl/man/a.txt", "/man", "/etc"),
            ("/u01/network/tools/help/a.txt", "help", "conf"),
        ]
        .map(|(path, from, to)| {
            near(
                "ConnectionStrings",
                path,
                "ftp://u:Hunter2x@ftp.corp\n",
                from,
                to,
            )
        }),
    );
    rows.extend(
        [
            ("/srv/docs/a.pod", ".pod", ".txt"),
            ("/u01/perl/man/a.txt", "/man", "/etc"),
            ("/usr/share/doc/x/a.txt", "/doc", "/app"),
        ]
        .map(|(path, from, to)| near("LinuxSecrets", path, bcrypt(), from, to)),
    );
    rows.extend(
        [
            ("/u01/apex/core/stuff.sql", "core", "data"),
            ("/dba/pages/p101.sql", "p101", "page101"),
            ("/u01/rdbms/admin/c0800050.sql", "c0800050", "users"),
            ("/srv/docs/a.htm", ".htm", ".txt"),
        ]
        .map(|(path, from, to)| {
            near(
                "SqlAccountCreation",
                path,
                "USER a IDENTIFIED BY Hunter2x;",
                from,
                to,
            )
        }),
    );
    rows.extend([
        near(
            "KubeconfigCredentials",
            "/home/u/.kube/config",
            "    token: example-token-of-the-docs\n",
            "example",
            "kubeadm",
        ),
        near(
            "VendorPrefixTokens",
            TXT,
            ["sq0", "atp-example", &alnum(22)].concat(),
            "example",
            "",
        ),
        near(
            "VendorKeywordSecrets",
            TXT,
            format!("heroku_example_id: {}\n", uuid()),
            "_example",
            "",
        ),
        near(
            "VendorKeywordSecrets",
            TXT,
            "heroku_id: 00000000-1b2c-3d4e-5f6a-7b8c9d0e1f2a\n",
            "00000000",
            "9f8e7d6c",
        ),
        near(
            "VendorKeywordSecrets",
            TXT,
            format!("# heroku_id: {}\n", uuid()),
            "# ",
            "",
        ),
        near(
            "JwtTokens",
            TXT,
            [
                "ey",
                "Jdummy",
                &alnum(12),
                ".ey",
                "J",
                &alnum(20),
                ".",
                &alnum(43),
            ]
            .concat(),
            "dummy",
            "",
        ),
    ]);
    rows
}
