//! An ordinary application: ordinary blocking sockets, no idea of the tunnel.

use anyhow::{bail, Result};
use std::io::{Read, Write};
use std::net::{TcpStream, UdpSocket};
use std::time::{Duration, Instant};

pub fn run(args: &[&str]) -> Result<()> {
    match args {
        // How long an application waits, and what it is told in the end.
        ["connect", to] => {
            let t = Instant::now();
            let r = TcpStream::connect(to);
            let ms = t.elapsed().as_millis();
            match r {
                Ok(mut s) => {
                    s.write_all(b"hello")?;
                    let mut b = [0; 5];
                    s.set_read_timeout(Some(Duration::from_secs(5)))?;
                    println!("{to}: connected after {ms} ms, echo {:?}", s.read_exact(&mut b).map(|_| b == *b"hello"));
                }
                Err(e) => println!("{to}: failed after {ms} ms: {e}"),
            }
        }
        [way @ ("up" | "down"), to, secs, streams] => {
            let (secs, streams): (u64, usize) = (secs.parse()?, streams.parse()?);
            let t = Instant::now();
            let end = t + Duration::from_secs(secs);
            let up = *way == "up";
            let threads: Vec<_> = (0..streams).map(|_| {
                let mut s = TcpStream::connect(to).unwrap();
                std::thread::spawn(move || -> Result<u64> {
                    let (mut b, mut n) = (vec![0; 256 * 1024], 0u64);
                    while Instant::now() < end {
                        match if up { s.write(&b)? } else { s.read(&mut b)? } {
                            0 => bail!("the other end closed after {n} bytes"),
                            moved => n += moved as u64,
                        }
                    }
                    Ok(n)
                })
            }).collect();
            let n = threads.into_iter().map(|t| t.join().unwrap()).sum::<Result<u64>>()?;
            println!("{way} x{streams}: {:.0} Mbit/s", n as f64 * 8.0 / t.elapsed().as_secs_f64() / 1e6);
        }
        ["rtt", to, count] => {
            let mut s = TcpStream::connect(to)?;
            s.set_nodelay(true)?;
            let mut b = [0; 64];
            let mut us = Vec::new();
            for _ in 0..count.parse()? {
                let t = Instant::now();
                s.write_all(&b)?;
                s.read_exact(&mut b)?;
                us.push(t.elapsed().as_micros());
            }
            if us.is_empty() {
                bail!("a count of at least 1");
            }
            us.sort();
            println!("rtt: median {} us, 99% {} us, max {} us", us[us.len() / 2], us[us.len() * 99 / 100], us[us.len() - 1]);
        }
        ["udp", to, size, count] => {
            let s = UdpSocket::bind("0.0.0.0:0")?;
            s.connect(to)?;
            s.set_read_timeout(Some(Duration::from_secs(1)))?;
            let (data, mut back, mut ok) = (vec![7; size.parse()?], vec![0; 65536], 0);
            let (count, mut last) = (count.parse::<u32>()?, String::new());
            for _ in 0..count {
                s.send(&data)?;
                match s.recv(&mut back) {
                    Ok(n) if back[..n] == data[..] => ok += 1,
                    Ok(n) => last = format!("{n} bytes came back"),
                    Err(e) => last = e.to_string(),
                }
            }
            println!("udp {size} bytes: {ok}/{count} came back {last}");
        }
        _ => bail!("bench connect <ip:port> | up|down <ip:port> <secs> <streams> | rtt <ip:port> <count> | udp <ip:port> <size> <count>"),
    }
    Ok(())
}
