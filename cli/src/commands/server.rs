use super::crack::CrackOpts;
use anyhow::{anyhow, Result};
use clap::{Args, ValueEnum};
use crossbeam_channel::{Receiver, Sender};
use hashassin_core::{hash_password, reduction_function, HashAlgo};
use std::{
    cmp,
    fs::File,
    io::{Read, Write}, // rmvd Read, BufRead, BufReader,
    net::IpAddr,
    net::SocketAddr,
    num::NonZeroUsize,
    path::PathBuf,
    str,
    sync::Arc,
    thread,
};
use tokio::{io::AsyncReadExt, io::AsyncWriteExt, io::BufReader, net::TcpListener, net::TcpStream};
use tokio_util::codec::{Decoder, Encoder, Framed};
use bytes::BytesMut;
use tracing::{debug, info, warn};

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
    pub async fn listen(&self, SO: ServerOpts) {
        info!("listening on {:?}", self.listener.local_addr());

        let CO = CrackOpts {
            in_path: PathBuf::new(),

            rainbow_table: SO.rainbow_table,

            threads: SO.threads,

            out_path: None,

            password_length: SO.password_length,

            num_links: SO.num_links,

            algorithm: SO.algorithm,
        };

        // accept connections!
        loop {
            let (stream, remote_addr) = self.listener.accept().await.unwrap();

            // we want to wait for an incoming connection and then do something with it
            info!("connection established from {remote_addr}");
            let conn = Connection::new(stream, remote_addr).await;
            println!("we have a connection");
            let COclone = CO.clone();
            tokio::task::spawn(async move {
                handle_connection(conn, COclone).await;
            });
        }
    }
    
    //Version of crack function from crack.rs that returns the password or password not found message as a string, might not be necessary and is outdated, commented out just incase I want to reference it
    //need to test how threading affects this - will it exit early?
    /*
    pub(crate) fn CrackSrv(opts: CrackOpts) -> String {
        let input_file = File::open(opts.in_path);
        let mut reader = BufReader::new(input_file);

        let rainbow_table = File::open(opts.rainbow_table);
        let table_reader = BufReader::new(rainbow_table);
        let mut rainbow_table = Vec::new();

        for line in table_reader.lines() {
            let line = line?.trim().to_string();
            let parts: Vec<&str> = line.split('\t').collect();
            if parts.len() == 2 {
                rainbow_table.push((parts[0].to_string(), parts[1].to_string()));
            }
        }

        //sets up the channels for sending lines to worker threads and for recieving hashed lines
        let (tx_line, rx_line): (Sender<Vec<u8>>, Receiver<Vec<u8>>) =
            crossbeam_channel::unbounded();
        let (tx_results, rx_results) = std::sync::mpsc::channel();

        let mut threads = vec![];
        let algo = opts.algorithm;
        //info!("Using the {algo:?} hashing algorithm");

        let max_threads = std::usize::MAX;
        let num_threads = cmp::min(opts.threads.get(), max_threads);
        //make sure user cant select 0 threads
        let num_threads = cmp::max(num_threads, 1);
        //println!("number of threads = {num_threads} and max threads = {max_threads}");
        info!(
            "number of threads being used = {num_threads} and max threads allowed = {max_threads}"
        );
        let rainbow_table = Arc::new(rainbow_table);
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
                    let mut found = false;
                    for round in 0..opts.num_links {
                        let mut current_hash = hash_to_crack.clone();
                        let mut final_password = String::new();
                        for link_number in 0..opts.num_links {
                            //this is the plain_text of hash need to check over and over again
                            let offset = link_number + round;
                            //println!("link number + round = {offset}");
                            let reduced_text =
                                reduction_function(&current_hash, offset, opts.password_length)?;
                            // println!("current password in chain: {reduced_text}");
                            //let mut hash = Vec::new();
                            for (start, end) in rainbow_table.iter() {
                                //println!("start = {start}, end = {end}");
                                if reduced_text == *end {
                                    let mut current_plaintext = start.clone();
                                    for link in 0..opts.num_links {
                                        let hash =
                                            hash_password(algo_clone.clone(), &current_plaintext)?;
                                        if hash == hash_to_crack {
                                            final_password = current_plaintext;
                                            info!("hash cracked pass = {final_password}");
                                            found = true;
                                            break;
                                        } else {
                                            current_plaintext =
                                                reduction_function(&hash, link, password_length)?;
                                        }
                                    }
                                }
                                if found {
                                    let cracked_hash = hex::encode(&hash_to_crack);
                                    //println!("Password found: {}", final_password);
                                    tx_results
                                        .send(format!("{}\t{}\n", cracked_hash, final_password))?;
                                    break;
                                }
                            }
                            if found {
                                break;
                            }
                            current_hash = hash_password(algo_clone.clone(), &reduced_text)?;
                        }
                        if found {
                            break;
                        }
                    }
                    if !found {
                        // Send a specific message if no password is found
                        tx_results.send(format!(
                            "{}\tPassword not found\n",
                            hex::encode(&hash_to_crack)
                        ))?;
                    }
                }
                Ok(())
            });
            threads.push(thread);
        }
        //this will hang if input is not 16 byte hash maybe add something to output error
        let mut buffer = vec![0u8; 16];
        //returns true if the result is ok to make sure buffer is correct size
        while reader.read_exact(&mut buffer).is_ok() {
            tx_line.send(buffer.clone())?;
            let tmp = hex::encode(buffer.clone());
            info!("sending hash {tmp}");
        }

        let mut retVal;
        // handles returning the password
        let print_thread = thread::spawn(move || -> Result<()> {
            info!("returning answer back to server");
            while let Ok(hash) = rx_results.recv() {
                retVal = hash;
            }
        });
        threads.push(print_thread);

        //thread clean up without using unwrap
        drop(tx_line);
        drop(tx_results);

        for thread in threads {
            thread
                .join()
                .map_err(|_e| anyhow!("Failed to join thread"))??;
        }

        return retVal;
    }*/
}

struct Connection {
    stream: TcpStream, // the stream we are talking to client over
    addr: SocketAddr,  // the remote connections address
}

impl Connection {
    async fn new(stream: TcpStream, addr: SocketAddr) -> Connection {
        Self { stream, addr }
    }

    async fn send_to_client(&mut self, data: String) -> std::io::Result<()> {
        let mut framed = Framed::new(&mut self.stream, NewlineCodec);
        //framed.write_buffer().extend_from_slice(data).await?;
        Ok(())
    }
}

/// Set up a socket and listen on it.
pub(crate) async fn server(opts: ServerOpts) -> Result<()> {
    //debug!("I'm running server()");
    //let my_env = std::env::var("MY_ENV")?;
    //warn!("my_env: {my_env}");

    let input_file = File::open(&opts.rainbow_table)?;

    let server = Server::new(opts.host, opts.port).await;
    info!("waiting for connection!");

    server.listen(opts).await;
    Ok(())
}

/// Handles a connection: when someone connects, take their hashpath and have the server call crack on that
async fn handle_connection(mut connection: Connection, CO: CrackOpts) {
    // when someone connects, take their hashpath and have the server call crack
    let mut buf = vec![0_u8; 100];
    loop {
        tokio::select! {
            // listen for hash path coming in from our client
            n_read = connection.stream.read(&mut buf) => {

                let x = &buf[0..n_read.unwrap()];
                let input_string = String::from_utf8_lossy(x).trim().to_string();

                //turn it into a PathBuf
                let hash_path: PathBuf = input_string.into();
                println!("hashpath is {:?}", hash_path);
                
                //use CO (CrackOpts to call Crack function, need to figure out returning to server)
                //Do we modify crack command to take in Connection parameters and have it use that to send to client?
                
                
                //NEED TO FIX send_to_client
                //connection.send_to_client();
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
        
        match buf.iter().position( |byte| *byte == b'\n' ){
            Some(index) =>{
                //newline found
                let line = buf.split_to(index+1);
                let line = &line[..line.len()-1];
                let line = std::str::from_utf8(line).unwrap();
                return Ok(Some(line.to_string()))
            }
            None => {
                return Ok(None)
            }
        }
    }

    fn decode_eof(&mut self, buf: &mut BytesMut) -> Result<Option<Self::Item>, Self::Error>
    {
        match self.decode(buf)? {
            Some(String) => {
                Ok(Some(String))
            }
            None => {
                if buf.is_empty() {
                    Ok(None)
                }
                else {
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

