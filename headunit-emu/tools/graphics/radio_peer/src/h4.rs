//! H4 on private controller pipes. Each HCI packet must fit in one
//! BCSP frame. Handle and payload are opaque to this adapter.
use std::io::{self, Read, Write};

const MAX_BCSP: usize = 4095;

#[derive(Debug, PartialEq)]
pub enum ControllerPacket {
    Event(Vec<u8>),
    Acl(Vec<u8>),
}

pub fn acl_valid(data: &[u8]) -> bool {
    (4..=MAX_BCSP).contains(&data.len())
        && usize::from(u16::from_le_bytes([data[2], data[3]])) == data.len() - 4
}

pub fn read(input: &mut impl Read) -> io::Result<ControllerPacket> {
    let mut ty = [0];
    input.read_exact(&mut ty)?;
    let mut header = [0; 4];
    let (size, count) = match ty[0] {
        4 => {
            input.read_exact(&mut header[..2])?;
            (2, usize::from(header[1]))
        }
        2 => {
            input.read_exact(&mut header)?;
            (4, usize::from(u16::from_le_bytes([header[2], header[3]])))
        }
        _ => return Err(io::ErrorKind::InvalidData.into()),
    };
    if count > MAX_BCSP - size {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut data = vec![0; size + count];
    data[..size].copy_from_slice(&header[..size]);
    input.read_exact(&mut data[size..])?;
    Ok(if ty[0] == 4 {
        ControllerPacket::Event(data)
    } else {
        ControllerPacket::Acl(data)
    })
}

pub fn write(output: &mut impl Write, acl: bool, data: &[u8]) -> io::Result<()> {
    let kind = match acl {
        true if acl_valid(data) => 2,
        false if data.len() >= 3 && usize::from(data[2]) + 3 == data.len() => 1,
        _ => return Err(io::ErrorKind::InvalidData.into()),
    };
    output.write_all(&[kind])?;
    output.write_all(data)?;
    output.flush()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn command_and_acl_boundaries() {
        let mut data = vec![1, 0x20, 0xfb, 0x0f];
        data.resize(MAX_BCSP, 0xc0);
        let mut wire = Vec::new();
        write(&mut wire, true, &data).unwrap();
        wire.extend_from_slice(&[4, 14, 4, 1, 3, 12, 0]);
        let mut input = Cursor::new(&wire);
        assert_eq!(
            read(&mut input).unwrap(),
            ControllerPacket::Acl(data.clone())
        );
        assert_eq!(
            read(&mut input).unwrap(),
            ControllerPacket::Event(vec![14, 4, 1, 3, 12, 0])
        );
        assert!(read(&mut input).is_err());
        let mut sent = vec![];
        write(&mut sent, false, &[3, 12, 0]).unwrap();
        assert_eq!(sent, [1, 3, 12, 0]);
        data.push(0);
        data[2] += 1;
        assert!(write(&mut sent, true, &data).is_err());
        assert!(write(&mut sent, false, &[0, 0, 1]).is_err());
        assert_eq!(sent.len(), 4);
    }

    #[test]
    fn incomplete_or_oversized_packets_never_return_partial_data() {
        for msg in [
            &[1, 3, 12, 0][..],
            &[2, 1, 0, 252, 15],
            &[2, 1, 0, 0, 0xff],
            &[2, 0, 0, 1, 0],
            &[4, 14, 3, 1],
            &[4],
            &[2],
            &[],
        ] {
            assert!(read(&mut Cursor::new(msg)).is_err());
        }
    }
}
