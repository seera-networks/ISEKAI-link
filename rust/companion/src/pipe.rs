//! Asking for the tunnel on Windows, where its packets then come and go the
//! way it was asked for: over the helper's pipe.

use std::os::windows::io::IntoRawHandle as _;
use std::path::Path;

use anyhow::{ensure, Context as _};
use companion_core::framed::Framed;
use companion_helper::protocol::{Reply, Request, MAX_LINE, PATIENCE};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::windows::named_pipe::NamedPipeClient;

pub type Device = Framed<NamedPipeClient>;

pub(crate) async fn ask(
    helper: &Path,
    request: Request,
) -> anyhow::Result<(Device, String, Option<String>)> {
    let helper = helper.to_owned();
    let connecting =
        tokio::task::spawn_blocking(move || companion_helper::windows::pipe::connect(&helper));
    let pipe = connecting.await??;
    // SAFETY: a pipe opened for overlapped I/O, which nothing else has.
    let mut pipe = unsafe { NamedPipeClient::from_raw_handle(pipe.into_raw_handle()) }?;

    let answer = tokio::time::timeout(PATIENCE, async {
        let mut line = serde_json::to_vec(&request)?;
        line.push(b'\n');
        pipe.write_all(&line).await?;
        // **To the end of the line and no further**: packets may be behind it.
        let mut answer = Vec::new();
        while !answer.ends_with(b"\n") {
            ensure!(answer.len() < MAX_LINE, "it is too long");
            answer.push(pipe.read_u8().await?);
        }
        Ok(answer)
    });
    let answer = answer.await.context("the helper did not answer")?;
    let answer = answer.context("read the helper's answer")?;
    match serde_json::from_slice(&answer).context("read the helper's answer")? {
        Reply::Refused(why) => anyhow::bail!("the helper refused: {why}"),
        Reply::Opened {
            interface,
            without_names,
        } => Ok((Framed::new(pipe), interface, without_names)),
    }
}
