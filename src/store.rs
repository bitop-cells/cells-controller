//! Select one authority. A failed PG operation never opens a local database.
use crate::fleet;
use std::{io, path::Path};

pub enum Store {
    Local(fleet::Controller),
    #[cfg(feature = "pg")]
    Cluster(Box<crate::pg::Ledger>),
}
impl Store {
    pub fn open(dir: &Path) -> io::Result<Self> {
        #[cfg(feature = "pg")]
        if let Some(path) = std::env::var_os("CELLS_PG_DIR") {
            return Ok(Self::Cluster(Box::new(crate::pg::Ledger::open(
                Path::new(&path),
            )?)));
        }
        Ok(Self::Local(fleet::Controller::open(dir)?))
    }
}
macro_rules! operation{
    ($name:ident($($arg:ident:$t:ty),*) -> $result:ty)=>{
        impl Store{
            pub fn $name(&mut self,$($arg:$t),*)->io::Result<$result>{
                match self{
                    Self::Local(db)=>db.$name($($arg),*),
                    #[cfg(feature="pg")]
                    Self::Cluster(db)=>db.$name($($arg),*),
                }
            }
        }
    }
}
operation!(destination(id:&str)->Option<String>);
operation!(assigned(name:&str)->Option<String>);
operation!(reserve(name:&str,host:&str)->());
operation!(observe(host:&str,items:&[(String,String)])->());
operation!(confirm(name:&str,host:&str,id:&str)->());
operation!(deleted(id:&str,host:&str)->());
