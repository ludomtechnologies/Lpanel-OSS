use std::{env, fs, io, path::PathBuf};

fn main() -> io::Result<()> {
    println!("cargo:rerun-if-changed=recipes");
    let mut catalog = String::from("&[\n");
    for app in ["wordpress", "laravel", "joomla"] {
        let recipe = PathBuf::from("recipes").join(format!("{app}.toml"));
        match fs::read_to_string(recipe) {
            Ok(source) => catalog.push_str(&format!("    ({app:?}, {source:?}),\n")),
            Err(error) if error.kind() == io::ErrorKind::NotFound => (),
            Err(error) => return Err(error),
        }
    }
    catalog.push_str("]\n");
    let output = env::var_os("OUT_DIR").ok_or_else(|| io::Error::other("missing OUT_DIR"))?;
    fs::write(PathBuf::from(output).join("app_recipes.rs"), catalog)
}
