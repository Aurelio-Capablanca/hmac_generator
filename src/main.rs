use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

fn issue_random_secret() -> String{
    let mut key = [0u8; 32];
    rand::fill(&mut key);
    println!("Hex Secret : {:?}",hex::encode(key));
    hex::encode(key)
}

fn sign_data(message : &str, secret_hex : &str) -> String {
    let secret_bytes = hex::decode(secret_hex).expect("invalid!");
    let mut mac = HmacSha256::new_from_slice(&secret_bytes).expect("no HMAC to act");
    mac.update(message.as_bytes());
    let results = mac.finalize();    
    hex::encode(results.into_bytes())
}

fn main() {    
    let secret = issue_random_secret();
    let message = "blackwaters_on_proceeed";    
    let signing = sign_data(message, &secret);
    println!("Signature : {:?} ",signing);
    println!("Message : {:?} ",message);
}
