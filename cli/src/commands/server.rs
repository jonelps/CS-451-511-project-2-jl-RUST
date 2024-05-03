use super::crack::get_hash_size;
use super::crack::CrackOpts;
use anyhow::Result;
use clap::Args;
use hashassin_core::{hash_crack, read_rainbow_table, HashAlgo};

use bytes::BytesMut;
use futures::SinkExt;
use std::io::Read;
use std::{
    fs::File,
    io::BufReader, // rmvd Read, BufRead, BufReader,
    net::IpAddr,
    net::SocketAddr,
    num::NonZeroUsize,
    path::PathBuf,
};
use tokio::{net::TcpListener, net::TcpStream};
use tokio_stream::StreamExt;
use tokio_util::codec::{Decoder, Encoder, Framed};
use tracing::info;

#[derive(Args, Debug, Clone)]
pub(crate) struct ServerOpts {
    #[clap(long, default_value = "127.0.0.1")]
    host: std::net::IpAddr,

    #[clap(long, default_value = "4515")]
    port: u16,

    #[clap(long)]
    rainbow_table: PathBuf,

    #[clap(long, default_value = "md5")]
    algorithm: HashAlgo,

    #[clap(long, default_value = "5")]
    num_links: NonZeroUsize,

    #[clap(long, default_value = "4")]
    password_length: NonZeroUsize,

    #[clap(long, default_value = "1")]
    threads: NonZeroUsize,
}

pub(crate) struct Server {
    listener: TcpListener, // we want to listen for connections from clients
}

impl Server {
    pub async fn new(ip_address: IpAddr, port: u16) -> Self {
        // create a listener
        let listener = TcpListener::bind((ip_address, port)).await.unwrap();

        Self { listener }
    }

    /// this method starts accepting connections to the server
    pub async fn listen(&self, so: ServerOpts) {
        info!("listening on {:?}", self.listener.local_addr());

        //make a crackopts parameter thats needed to run crack
        let co = CrackOpts {
            in_path: PathBuf::new(),

            rainbow_table: so.rainbow_table,

            threads: so.threads,

            out_path: None,

            password_length: so.password_length,

            num_links: so.num_links,

            algorithm: so.algorithm,
        };

        // accept connections!
        //Do I want each connection to be a thread?
        loop {
            let (stream, remote_addr) = self.listener.accept().await.unwrap();

            // we want to wait for an incoming connection and then do something with it
            info!("connection established from {remote_addr}");
            let conn = Connection::new(stream, remote_addr).await;
            //println!("we have a connection");
            let coclone = co.clone();
            tokio::task::spawn(async move {
                handle_connection(conn, coclone).await;
            });
        }
    }
}

struct Connection {
    stream: TcpStream, // the stream we are talking to client over
    addr: SocketAddr,  // the remote connections address
}

impl Connection {
    async fn new(stream: TcpStream, addr: SocketAddr) -> Connection {
        Self { stream, addr }
    }
}

/// Set up a socket and listen on it.
pub(crate) async fn server(opts: ServerOpts) -> Result<()> {
    //debug!("I'm running server()");
    //let my_env = std::env::var("MY_ENV")?;
    //warn!("my_env: {my_env}");

    let server = Server::new(opts.host, opts.port).await;
    info!("waiting for connection!");

    server.listen(opts).await;
    Ok(())
}

/// Handles a connection: when someone connects, take their hashpath and have the server call crack on that
async fn handle_connection(connection: Connection, mut co: CrackOpts) {
    let mut framed = Framed::new(connection.stream, NewlineCodec::new());

    while let Some(msg) = framed.next().await {
        match msg {
            Ok(input) => {
                //turn string into a PathBuf
                let hash_path: PathBuf = input.trim().into();
                //println!("hashpath is {:?}", hash_path);

                //update CrackOpts with user hash path
                co.in_path = hash_path;

                //read from hash file
                let hash_file = File::open(co.in_path.clone());
                match hash_file {
                    Ok(hp) => {
                        let mut reader = BufReader::new(hp);

                        match get_hash_size(co.algorithm.clone()) {
                            Ok(hash_size) => {
                                //this will hang if input is not 16 byte hash maybe add something to output error
                                let mut buffer = vec![0u8; hash_size];
                                // returns true if the result is ok to make sure buffer is correct size
                                while reader.read_exact(&mut buffer).is_ok() {
                                    let tmp = hex::encode(buffer.clone());
                                    info!("sending hash {tmp}");

                                    match read_rainbow_table(co.rainbow_table.clone()) {
                                        Ok(translated_rt) => {
                                            let result = hash_crack(
                                                buffer.clone(),
                                                translated_rt,
                                                co.algorithm.clone(),
                                                co.num_links.into(),
                                                co.password_length.clone(),
                                            );
                                            match result {
                                                Ok(answer) => {
                                                    //println!("answer is {answer}");
                                                    //send answer back to client terminal
                                                    let answer = format!("{:<1}", answer);
                                                    //println!("formated answer is {answer}");
                                                    let _ = framed.send(answer).await;
                                                }
                                                Err(err) => {
                                                    let _ = framed
                                                        .send("Error cracking password".to_string())
                                                        .await;
                                                    eprintln!("Error cracking password: {}", err)
                                                }
                                            }
                                            //println!("result is {result}");
                                        }
                                        Err(err) => {
                                            let _ = framed
                                                .send("Error reading rainbow table".to_string())
                                                .await;
                                            eprintln!("Error reading rainbow table: {}", err);
                                        }
                                    }
                                }
                            }

                            Err(err) => {
                                let _ = framed.send("Error getting hash size".to_string()).await;
                                eprintln!("Error getting hash size: {}", err);
                            }
                        }
                    }
                    Err(err) => {
                        let _ = framed
                            .send("Error opening the inputted Hash_path file".to_string())
                            .await;
                        eprintln!("Error opening the inputted Hash_path file: {}", err);
                    }
                }
            }
            Err(_err) => {
                let _ = framed.send("Error with framed.next".to_string()).await;
                panic!("Error with framed.next");
            }
        }
    }
}

pub struct NewlineCodec;

impl NewlineCodec {
    pub fn new() -> Self {
        NewlineCodec
    }
}

impl Decoder for NewlineCodec {
    type Item = String;
    type Error = std::io::Error;

    fn decode(&mut self, buf: &mut BytesMut) -> Result<Option<Self::Item>, Self::Error> {
        // Search for the newline character in the buffer

        match buf.iter().position(|byte| *byte == b'\n') {
            Some(index) => {
                //newline found
                let line = buf.split_to(index + 1);
                let line = &line[..line.len() - 1];
                let line = std::str::from_utf8(line).unwrap();
                return Ok(Some(line.to_string()));
            }
            None => return Ok(None),
        }
    }

    fn decode_eof(&mut self, buf: &mut BytesMut) -> Result<Option<Self::Item>, Self::Error> {
        match self.decode(buf)? {
            Some(string) => Ok(Some(string)),
            None => {
                if buf.is_empty() {
                    Ok(None)
                } else {
                    let line = buf.split_to(buf.len());
                    let line = String::from_utf8((&line).to_vec()).unwrap();
                    Ok(Some(line.to_string()))
                }
            }
        }
    }
}

impl Encoder<String> for NewlineCodec {
    type Error = std::io::Error;

    fn encode(&mut self, item: String, buf: &mut BytesMut) -> Result<(), Self::Error> {
        buf.reserve(item.len() + 1);
        buf.extend_from_slice(item.as_bytes()); // convert to bytes
        buf.extend_from_slice(&([b'\n'])); // Append newline character
        Ok(())
    }
}
