use rand::distr::{ Alphanumeric, SampleString };
use sha2::{ Sha256, Digest };
//  sha2 11 format不直接可用，使用官方推荐的base16ct处理format
use base16ct::HexDisplay;

fn main() {
  let salt_string: String = Alphanumeric.sample_string(&mut rand::rng(), 32);
  println!("input password:");
  let mut input_content = String::new();
  // 输入
  std::io::stdin().read_line(&mut input_content).unwrap();
  // 去除空白
  input_content = input_content.trim().to_string();
  println!("password: {}", input_content);
  println!("salt: {}", salt_string);
  println!("password hash: {}", format!("{:x}", HexDisplay(&Sha256::digest(&input_content))));
  println!("password salt hash: {}", format!("{:x}", HexDisplay(&Sha256::digest(format!("{}{}", input_content, salt_string)))));
}