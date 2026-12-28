//! Tiny command-line front end to the core, used for interop testing.
//! cargo run -p harpocrates-core --example hcli -- <cmd> ...
use harpocrates_core::*;
fn main() -> anyhow::Result<()> {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let ks = Keystore::open(&a[1])?;
    match a[0].as_str() {
        "gen" => { let c = ks.save(generate(&a[2], &a[3], KeyKind::Cv25519, Some(3))?)?; println!("{}", c.fingerprint()); }
        "import" => { for k in ks.import(&std::fs::read(&a[2])?)? { println!("{} {}", k.fingerprint, k.primary_user_id); } }
        "export" => print!("{}", armored_public(&ks.get(&a[2])?)?),
        "encrypt" => { let certs = a[4..].iter().map(|f| ks.get(f)).collect::<anyhow::Result<Vec<_>>>()?;
                       encrypt_file(a[2].as_ref(), a[3].as_ref(), &certs, a[3].ends_with(".asc"))?; }
        "decrypt" => println!("{:?}", decrypt_file(a[2].as_ref(), a[3].as_ref(), &ks.secret_certs()?, &a[4])?),
        "expire" => { ks.set_expiration(&a[2], &a[3], Some(a[4].parse()?))?; } // years; 0 = never
        "list" => for k in ks.list()? { println!("{} {} secret={}", k.fingerprint, k.primary_user_id, k.has_secret); },
        _ => anyhow::bail!("unknown command"),
    }
    Ok(())
}
