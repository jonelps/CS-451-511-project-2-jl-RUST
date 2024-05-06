use super::crack::get_hash_size;
use super::crack::CrackOpts;
use anyhow::{anyhow, Result};
use bytes::BytesMut;
use clap::Args;
use crossbeam_channel::{Receiver, Sender};
use futures::SinkExt;
use hashassin_core::{hash_crack, hex_to_bytes, read_rainbow_table, Frame, HashAlgo};
use std::io::Read;
use std::{
    cmp,
    fs::File,
    io::BufReader, // rmvd Read, BufRead, BufReader,
    net::IpAddr,
    num::NonZeroUsize,
    path::PathBuf,
    sync::Arc,
    sync::Mutex,
    thread,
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
    pub async fn new(ip_address: IpAddr, port: u16) -> Result<Self> {
        // create a listener
        match TcpListener::bind((ip_address, port)).await {
            Ok(listener) => Ok(Self { listener }),
            Err(err) => Err(anyhow!("Error binding to socket: {}", err)),
        }
    }

    /// this method starts accepting connections to the server
    pub async fn listen(&self, so: ServerOpts) -> Result<()> {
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
        loop {
            match self.listener.accept().await {
                Ok((stream, remote_addr)) => {
                    // we want to wait for an incoming connection and then do something with it
                    info!("connection established from {remote_addr}");
                    let conn = Connection::new(stream).await;
                    //println!("we have a connection");
                    let coclone = co.clone();
                    tokio::task::spawn(async move {
                        handle_connection(conn, coclone).await;
                    });
                }
                Err(err) => return Err(anyhow!("accepting connection: {}", err)),
            }
        }
    }
}

struct Connection {
    stream: TcpStream, // the stream we are talking to client over
}

impl Connection {
    async fn new(stream: TcpStream) -> Connection {
        Self { stream }
    }
}

/// Set up a socket and listen on it.
pub(crate) async fn server(opts: ServerOpts) -> Result<()> {
    //debug!("I'm running server()");
    //let my_env = std::env::var("MY_ENV")?;
    //warn!("my_env: {my_env}");

    //let server = Server::new(opts.host, opts.port).await;
    match Server::new(opts.host, opts.port).await {
        Ok(server) => {
            info!("waiting for connection!");
            let _ = server.listen(opts).await;
            Ok(())
        }
        Err(err) => Err(anyhow!("Error creating server: {}", err)),
    }
}

/// Handles a connection: when someone connects, the new user will send a path to the hash that they want the server to call crack on
/// The server will take input, match it to correct type
/// if passed hash as hex, convert it to bytes and crack it, return answer to client
/// if passed path to hash, turn it into a PathBuf, and call the crack function on that, the result gets returned to the user using the NewlineCodecs I created
/// everything else prompts a message to user telling them what format to use
async fn handle_connection(connection: Connection, mut co: CrackOpts) {
    let mut framed = Framed::new(connection.stream, NewlineCodec::new());
    let _ = framed.send("Valid input types:\nUse either \"CRACK *hash as hex*\" or \"CRACK_PATH *path*\" to hash file".to_string()).await;

    while let Some(msg) = framed.next().await {
        match msg {
            Ok(input) => {
                match input {
                    //user passed a hash as hex
                    Frame::Hash(val) => {
                        //let rt = read_rainbow_table(co.rainbow_table);
                        //println!("TRYING this:{val}");
                        //pop end of line char
                        let mut tmp = val.clone();
                        tmp.pop();

                        //conver to byte vec
                        let byte_vec = hex_to_bytes(&tmp);
                        if byte_vec.is_none() {
                            let _ = framed.send("Error converting hex to bytes, make sure the hex has an even number of chars".to_string()).await;
                            eprintln!("Error converting hex to bytes, make sure the hex has an even number of chars");
                        }
                        //crack the hex
                        else if let Some(bv) = byte_vec {
                            match read_rainbow_table(co.rainbow_table.clone()) {
                                Ok(rt) => {
                                    let answer = hash_crack(
                                        bv,
                                        rt,
                                        co.algorithm.clone(),
                                        co.num_links.into(),
                                        co.password_length,
                                    );
                                    match answer {
                                        Ok(result) => {
                                            let _ = framed.send(result.to_string()).await;
                                        }
                                        Err(err) => {
                                            let _ = framed
                                                .send("Error cracking hash".to_string())
                                                .await;
                                            let x = err.to_string();
                                            let _ = framed.send(x).await;
                                            eprintln!("Error cracking hash: {}", err)
                                        }
                                    }
                                }
                                Err(err) => {
                                    let _ = framed
                                        .send("Error converting rainbow table".to_string())
                                        .await;
                                    let x = err.to_string();
                                    let _ = framed.send(x).await;
                                    eprintln!("Error converting rainbow table: {}", err)
                                }
                            }
                        }
                    }
                    //user passed path to hex file
                    Frame::HashPath(val) => {
                        //turn string into a PathBuf
                        let hash_path: PathBuf = val.trim().into();
                        //println!("hashpath is {:?}", hash_path);
                        //println!("rainbow is {:?}", co.rainbow_table);

                        //update CrackOpts with user hash path
                        co.in_path = hash_path;

                        match crack_user_hash(co.clone()) {
                            Ok(result_vec) => {
                                //println!("returned len is {}", result_vec.len());
                                for item in &result_vec {
                                    //println!("item is {item}");
                                    let _ = framed.send(item.to_string()).await;
                                }
                            }
                            Err(err) => {
                                let _ = framed.send("Error cracking password".to_string()).await;
                                let x = err.to_string();
                                let _ = framed.send(x).await;
                                eprintln!("Error cracking password: {}", err)
                            }
                        }
                    }
                    Frame::Misc(_val) => {
                        let _ = framed.send("Client didn't submit a valid prompt type. Use either \"CRACK *hash as hex*\" or \"CRACK_PATH *path*\" to hash file".to_string()).await;
                        println!("Client didn't submit a valid prompt type. Use either \"CRACK *hash as hex*\" or \"CRACK_PATH *path*\" to hash file");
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

#[derive(Clone)]
pub struct NewlineCodec;

impl NewlineCodec {
    pub fn new() -> Self {
        NewlineCodec
    }
}

impl Decoder for NewlineCodec {
    type Item = Frame;
    type Error = std::io::Error;

    fn decode(&mut self, buf: &mut BytesMut) -> Result<Option<Self::Item>, Self::Error> {
        match buf.iter().position(|byte| *byte == b'\n') {
            Some(index) => {
                //newline found
                let line = buf.split_to(index + 1);
                let line = &line[..line.len() - 1];

                match std::str::from_utf8(line) {
                    Ok(line) => {
                        if let Some(stripped) = line.strip_prefix("CRACK ") {
                            let line = stripped;
                            Ok(Some(Frame::Hash(line.to_string())))
                        } else if let Some(stripped) = line.strip_prefix("CRACK_PATH ") {
                            let line = stripped;
                            //println!("line is {line}");
                            Ok(Some(Frame::HashPath(line.to_string())))
                        } else {
                            Ok(Some(Frame::Misc(line.to_string())))
                        }
                    }
                    Err(err) => Err(std::io::Error::new(std::io::ErrorKind::InvalidData, err)),
                }
            }
            None => Ok(None),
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
                    match String::from_utf8((line).to_vec()) {
                        Ok(line) => {
                            if let Some(stripped) = line.strip_prefix("CRACK ") {
                                let line = stripped;
                                //let line = format!("c {}", line);
                                Ok(Some(Frame::Hash(line.to_string())))
                            } else if let Some(stripped) = line.strip_prefix("CRACK_PATH ") {
                                let line = stripped;
                                //println!("line is {line}");
                                //let line = format!("p {}", line);
                                Ok(Some(Frame::HashPath(line.to_string())))
                            } else {
                                //let line = format!("m {}", line);
                                Ok(Some(Frame::Misc(line.to_string())))
                            }
                        }
                        Err(err) => Err(std::io::Error::new(std::io::ErrorKind::InvalidData, err)),
                    }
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

///A modified version of the crack function from crack.rs that instead of printing the results to either stdout or out_path,
/// will return them in a vector that the handle_connection function can use to send the clients answers
/// This is where the threading is implemented for the server
fn crack_user_hash(opts: CrackOpts) -> Result<Vec<String>> {
    let input_file = File::open(opts.in_path)?;
    let mut reader = BufReader::new(input_file);

    //sets up the channels for sending lines to worker threads and for recieving hashed lines
    let (tx_line, rx_line): (Sender<Vec<u8>>, Receiver<Vec<u8>>) = crossbeam_channel::unbounded();
    let (tx_results, rx_results) = std::sync::mpsc::channel();

    let mut threads = vec![];
    let algo = opts.algorithm;
    //info!("Using the {algo:?} hashing algorithm");

    let max_threads = std::usize::MAX;
    let num_threads = cmp::min(opts.threads.get(), max_threads);
    //make sure user cant select 0 threads
    let num_threads = cmp::max(num_threads, 1);
    //println!("number of threads = {num_threads} and max threads = {max_threads}");
    info!("number of threads being used = {num_threads} and max threads allowed = {max_threads}");
    let hash_size = get_hash_size(algo.clone());

    // this should make the rainbow table vector thread safe
    let rainbow_table = read_rainbow_table(opts.rainbow_table)?;
    // spawn hashing worker threads that recieve passwords through crossbeam channel then call hash_passwords on them to hash each password using selected algorithm
    // number of threads is the number of threads used to crack each hash
    // this way you can give each chain a thread or close to that and walk each chain
    for _ in 0..num_threads {
        let rx_line = rx_line.clone();
        let tx_results = tx_results.clone();
        let algo_clone = algo.clone();
        //might need this atomic reference for threads to access rainbow table
        let rainbow_table = Arc::clone(&rainbow_table);
        //let num_links = opts.num_links;
        let password_length = opts.password_length;
        let thread = thread::spawn(move || -> Result<()> {
            while let Ok(hash_to_crack) = rx_line.recv() {
                let results = hash_crack(
                    hash_to_crack.clone(),
                    rainbow_table.clone(),
                    algo_clone.clone(),
                    opts.num_links.into(),
                    password_length,
                )?;
                info!("Result of hash_crack: {}", results.clone());
                tx_results.send(results)?;
            }
            Ok(())
        });
        threads.push(thread);
    }
    //this will hang if input is not 16 byte hash maybe add something to output error
    let mut buffer = vec![0u8; hash_size?];
    // returns true if the result is ok to make sure buffer is correct size
    while reader.read_exact(&mut buffer).is_ok() {
        tx_line.send(buffer.clone())?;
        let tmp = hex::encode(buffer.clone());
        info!("sending hash {tmp}");
    }

    let answer_vec = Arc::new(Mutex::new(Vec::new()));

    let cloned_av = Arc::clone(&answer_vec);
    let print_thread = thread::spawn(move || -> Result<()> {
        info!("appending to result vector");
        while let Ok(result) = rx_results.recv() {
            //put into vector that holds answers for return to client
            //println!("sending: {result}");
            let mut vec = match cloned_av.lock() {
                Ok(guard) => guard,
                Err(err) => return Err(anyhow!("Error with print_thread in cracking: {}", err)),
            };
            vec.push(result);
            //println!("len is {}", answer_vec.len());
        }
        Ok(())
    });
    threads.push(print_thread);

    drop(tx_line);
    drop(tx_results);

    for thread in threads {
        thread
            .join()
            .map_err(|_e| anyhow!("Failed to join thread"))??;
    }
    let result_vec = match answer_vec.lock() {
        Ok(guard) => guard.clone(),
        Err(err) => {
            return Err(anyhow!("Failed to lock answer_vec: {}", err));
        }
    };
    Ok(result_vec)
}
