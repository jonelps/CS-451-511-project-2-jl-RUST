use anyhow::{anyhow, Result};
use clap::Args;
use crossbeam_channel::{Receiver, Sender};
use hashassin_core::gen_password;
use std::{cmp, fs::File, io::Write, num::NonZeroUsize, path::PathBuf, thread};
use tracing::info;

///Responsible for the arguments required for password generation
#[derive(Args, Debug, Clone)]
pub(crate) struct PasswordOpts {
    /// minimum number of characters to be used in generated passwords
    #[clap(long, default_value = "4")]
    min_chars: u32,

    /// maximum number of characters to be used in generated passwords
    #[clap(long, default_value = "4")]
    max_chars: u32,

    ///output path to print to, default is stdout
    #[clap(long)]
    out_path: Option<PathBuf>,

    ///declare number of threads used in generation
    #[clap(long, default_value = "1")]
    threads: NonZeroUsize,

    ///number of passwords to be generated
    #[clap(long, default_value = "1")]
    num_to_gen: usize,
}

///This function will generate passwords based on user parameters
///Those parameters are:
///
/// min-chars: minimum number of characters to be used in generated passwords
/// max-chars: maximum number of characters to be used in generated passwords
/// out-path: output path to print to, default is stdout
/// threads: declare number of worker threads used in generation
/// num-to-gen: number of passwords to be generated
///
/// The function is structured where 1 main thread will pass the necessary parameters to x number of worker threads via channels.
/// The worker threads will generate a password and then send them to a seperate thread responsible for printing to stdout or the designated path.
pub(crate) fn gen_passwords(opts: PasswordOpts) -> Result<()> {
    //make sure input is valid
    if opts.min_chars == 0 || opts.max_chars == 0 {
        return Err(anyhow!("You must input a min-chars value that is less greater than 0 and a max-chars value greater than or equal to min-chars (default for both is 4)"));
    }
    if opts.min_chars > opts.max_chars {
        //min chars is greater than max chars, obv an inconsistency so return early and ask for correct input
        return Err(anyhow!("You must input a min-chars value that is less than max-chars (default for max-chars is 4)"));
    }
    if opts.num_to_gen < 1 {
        //num_to_gen has to be at least 1
        return Err(anyhow!(
            "You must input a num-to-gen value that is at least 1"
        ));
    }

    let max_threads = std::isize::MAX as usize;
    let num_threads = cmp::min(opts.threads.get(), max_threads);
    //make sure user cant select 0 threads
    let num_threads = cmp::max(num_threads, 1);

    //needed to fix complexity error
    type ParSend = Sender<(u32, u32)>;
    type ParRecv = Receiver<(u32, u32)>;
    //sets up the channels for sending parameters to worker threads and for recieving passwords
    let (tx_par, rx_par): (ParSend, ParRecv) = crossbeam_channel::unbounded();
    let (tx_pass, rx_pass) = std::sync::mpsc::channel();

    let mut threads = vec![];
    info!(
        "Starting generation of {} passwords using {} threads.",
        opts.num_to_gen, opts.threads
    );
    for _ in 0..num_threads {
        let rx_par = rx_par.clone();
        let tx_pass = tx_pass.clone();

        let thread = thread::spawn(move || -> Result<()> {
            // loop until the passwords gen channel is closed
            while let Ok(params) = rx_par.recv() {
                // gen a password
                let pass = gen_password(params.0, params.1);
                info!("Generated password {}", pass);
                tx_pass.send(pass)?;
            }
            Ok(())
        });
        threads.push(thread);
    }

    if let Some(out_file) = &opts.out_path {
        let out_string = out_file.to_string_lossy().into_owned();
        info!("Printing passwords out to {}", out_string);
    } else {
        info!("Printing password(s) out to stdout");
    }

    let print_thread = thread::spawn(move || -> Result<()> {
        if let Some(out_file) = opts.out_path {
            let mut out = File::create(out_file)?;

            while let Ok(pass) = rx_pass.recv() {
                //write everything in buffer to file
                out.write_all(pass.as_bytes())?;
                out.write_all(b"\n")?;
            }
            Ok(())
        } else {
            while let Ok(pass) = rx_pass.recv() {
                //write to stdout
                let mut out = std::io::stdout().lock();
                out.write_all(pass.as_bytes())?;
                out.write_all(b"\n")?;
                drop(out);
            }
            Ok(())
        }
    });
    threads.push(print_thread);

    // while we still need passwords, send the params to make passwords. This is the main thread everythintg else waits for this to send params
    for _ in 0..opts.num_to_gen {
        let params = (opts.min_chars, opts.max_chars);
        info!("Sending min-char/max-char parameters to worker thread");
        let _ = tx_par.send(params);
    }

    //clean up
    drop(tx_par);
    drop(tx_pass);

    for thread in threads {
        thread
            .join()
            .map_err(|_e| anyhow!("Failed to join thread"))??;
    }
    info!("Finished generating passwords.");
    Ok(())
}
