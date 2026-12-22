// SPDX-License-Identifier: MIT
//! An OpenPGP vault (KPR 0006, 6) as clients made them up to kernoid 0.9. Neither the SDK nor the server makes one any
//! more, so it is put into the server's database: `KERNOID_TEST_PSQL` is a command that reads SQL there
//! (`scripts/client-check.sh`).

use std::io::Write;
use std::process::{Command, Stdio};

use kernoid_client::{Client, e2e::E2e, files};
use kernoid_codec::hex;
use kernoid_crypt::openpgp::{Kind, PublicKey, SecretKey, message};

/// Makes a vault with its name at the top of the account's store – its secret key wrapped for the account's own key,
/// which is set up –; its id. None without a database to put it into.
pub async fn openpgp_vault(client: &Client, e2e: &mut E2e, address: &str, name: &str) -> Option<String> {
    let psql = std::env::var("KERNOID_TEST_PSQL").ok()?;
    let account = client.primary(kernoid_client::FILENODE).unwrap();
    let opaque = format!("k-old-{}", std::process::id());
    files::create_directory(client, &account, None, &opaque).await.unwrap();
    let top = files::children(client, &account, None).await.unwrap();
    let id = top.into_iter().find(|node| node.name == opaque).unwrap().id;

    let own: Vec<PublicKey> =
        e2e.lookup(client, &[address.to_owned()]).await.unwrap().into_values().flatten().collect();
    let key = SecretKey::generate(Kind::Pqc, &["vault@vault.invalid"]).unwrap();
    let wrapped =
        message::encrypt(key.export().unwrap().as_bytes(), &own.iter().collect::<Vec<_>>(), None, false).unwrap();
    let public = key.public();
    let sealed_name = message::encrypt(name.as_bytes(), &[&public], None, false).unwrap();
    let sql = format!(
        "UPDATE file_nodes SET vault_id = id, vault_key = decode('{}', 'hex'), encrypted_name = decode('{}', 'hex')
         WHERE id = '{id}';
         INSERT INTO file_vault_keys (vault_id, account_id, sealed) VALUES ('{id}', '{account}', decode('{}', 'hex'));",
        hex::encode(public.to_bytes().unwrap()),
        hex::encode(sealed_name),
        hex::encode(wrapped),
    );
    let mut child = Command::new("sh").arg("-c").arg(psql).stdin(Stdio::piped()).stdout(Stdio::null()).spawn().unwrap();
    child.stdin.take().unwrap().write_all(sql.as_bytes()).unwrap();
    assert!(child.wait().unwrap().success(), "psql");
    Some(id)
}
