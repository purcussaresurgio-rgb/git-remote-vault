use std::env;
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use crate::error::VaultError;

const SSH_AGENTC_REQUEST_IDENTITIES: u8 = 11;
const SSH_AGENT_IDENTITIES_ANSWER: u8 = 12;
const SSH_AGENTC_SIGN_REQUEST: u8 = 13;
const SSH_AGENT_SIGN_RESPONSE: u8 = 14;

#[derive(Clone, Debug)]
pub struct AgentEd25519Key {
    pub key_type: String,
    pub pubkey_bytes: [u8; 32],
    pub blob: Vec<u8>,
    pub comment: String,
}

fn read_u32(buf: &[u8], offset: &mut usize) -> Result<u32, VaultError> {
    if *offset + 4 > buf.len() {
        return Err(VaultError::Crypto("Truncated ssh-agent message".into()));
    }
    let val = u32::from_be_bytes([
        buf[*offset],
        buf[*offset + 1],
        buf[*offset + 2],
        buf[*offset + 3],
    ]);
    *offset += 4;
    Ok(val)
}

fn read_bytes<'a>(buf: &'a [u8], offset: &mut usize) -> Result<&'a [u8], VaultError> {
    let len = usize::try_from(read_u32(buf, offset)?)
        .map_err(|_| VaultError::Crypto("Invalid length in ssh-agent packet".into()))?;
    if *offset + len > buf.len() {
        return Err(VaultError::Crypto("Truncated ssh-agent field".into()));
    }
    let slice = &buf[*offset..*offset + len];
    *offset += len;
    Ok(slice)
}

fn write_bytes(out: &mut Vec<u8>, data: &[u8]) -> Result<(), VaultError> {
    let len = u32::try_from(data.len())
        .map_err(|_| VaultError::Crypto("ssh-agent payload exceeds u32".into()))?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(data);
    Ok(())
}

fn send_agent_request(payload: &[u8]) -> Result<Vec<u8>, VaultError> {
    let sock_path = env::var("SSH_AUTH_SOCK").map_err(|_| {
        VaultError::Crypto("SSH_AUTH_SOCK is not set; start ssh-agent or unlock your hardware key".into())
    })?;
    let mut stream = UnixStream::connect(&sock_path)
        .map_err(|e| VaultError::Crypto(format!("Failed to connect to SSH_AUTH_SOCK: {e}")))?;

    let req_len = u32::try_from(payload.len())
        .map_err(|_| VaultError::Crypto("ssh-agent request too large".into()))?;
    stream.write_all(&req_len.to_be_bytes())?;
    stream.write_all(payload)?;
    stream.flush()?;

    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf)?;
    let resp_len = usize::try_from(u32::from_be_bytes(len_buf))
        .map_err(|_| VaultError::Crypto("Invalid ssh-agent response length".into()))?;
    if resp_len == 0 || resp_len > 1024 * 1024 {
        return Err(VaultError::Crypto("Invalid ssh-agent frame size".into()));
    }

    let mut resp = vec![0u8; resp_len];
    stream.read_exact(&mut resp)?;
    Ok(resp)
}

pub fn list_ed25519_keys() -> Result<Vec<AgentEd25519Key>, VaultError> {
    let resp = send_agent_request(&[SSH_AGENTC_REQUEST_IDENTITIES])?;
    if resp.first() != Some(&SSH_AGENT_IDENTITIES_ANSWER) {
        return Err(VaultError::Crypto(
            "ssh-agent rejected identity listing request".into(),
        ));
    }

    let mut offset = 1;
    let count = read_u32(&resp, &mut offset)?;
    let mut keys = Vec::new();

    for _ in 0..count {
        let blob = read_bytes(&resp, &mut offset)?.to_vec();
        let comment_bytes = read_bytes(&resp, &mut offset)?;
        let comment = String::from_utf8_lossy(comment_bytes).into_owned();

        let mut blob_off = 0;
        let Ok(key_type_bytes) = read_bytes(&blob, &mut blob_off) else {
            continue;
        };
        let key_type = String::from_utf8_lossy(key_type_bytes).into_owned();

        if key_type == "ssh-ed25519" || key_type == "sk-ssh-ed25519@openssh.com" {
            let Ok(pk_slice) = read_bytes(&blob, &mut blob_off) else {
                continue;
            };
            if let Ok(pubkey_bytes) = <[u8; 32]>::try_from(pk_slice) {
                keys.push(AgentEd25519Key {
                    key_type,
                    pubkey_bytes,
                    blob,
                    comment,
                });
            }
        }
    }

    Ok(keys)
}

pub fn sign_with_agent(expected_pubkey: &[u8; 32], message: &[u8]) -> Result<[u8; 64], VaultError> {
    let keys = list_ed25519_keys()?;
    let matching = keys
        .iter()
        .find(|k| &k.pubkey_bytes == expected_pubkey)
        .ok_or_else(|| {
            VaultError::Crypto(format!(
                "Expected Ed25519 key did:key:ed25519:{} not found in active ssh-agent",
                hex::encode(expected_pubkey)
            ))
        })?;

    let mut req = Vec::with_capacity(1 + 4 + matching.blob.len() + 4 + message.len() + 4);
    req.push(SSH_AGENTC_SIGN_REQUEST);
    write_bytes(&mut req, &matching.blob)?;
    write_bytes(&mut req, message)?;
    req.extend_from_slice(&0u32.to_be_bytes());

    let resp = send_agent_request(&req)?;
    if resp.first() != Some(&SSH_AGENT_SIGN_RESPONSE) {
        return Err(VaultError::Crypto(
            "ssh-agent refused to sign (check hardware key touch prompt or lock state)".into(),
        ));
    }

    let mut offset = 1;
    let sig_blob = read_bytes(&resp, &mut offset)?;
    let mut sig_off = 0;
    let _sig_type = read_bytes(sig_blob, &mut sig_off)?;
    let raw_sig = read_bytes(sig_blob, &mut sig_off)?;

    let sig_arr: [u8; 64] = raw_sig
        .try_into()
        .map_err(|_| VaultError::Crypto("Invalid Ed25519 signature length from ssh-agent".into()))?;
    Ok(sig_arr)
}
