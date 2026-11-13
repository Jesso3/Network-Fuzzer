use std::fs::File;
use pcap_file::pcapng::{Block::InterfaceStatistics, Block::EnhancedPacket, PcapNgReader};
use etherparse::{SlicedPacket, TransportSlice};
use rusqlite::{Connection, Result};

fn numArr2Bytes(nums: &[u8]){
    for num in nums{
        print!("{}", *num as char);
    }
    println!();
}

fn main(){
    let mut packetNum: i32 = 0;
    let file_in = File::open("httptest.pcapng").expect("Error opening file");
    let mut pcapng_reader = PcapNgReader::new(file_in).unwrap();

    // Read test.pcapng
    while let Some(block) = pcapng_reader.next_block() {
        let block = block.unwrap();
        //println!("{:?}", block);
        println!();

            match block{
                InterfaceStatistics(stats) => {
                    println!("Statistics: {:?}", stats);
                },
                EnhancedPacket(packet) => {
                    //println!("packet: {:?}", packet);
                    //numArr2Bytes(&packet.data);
                    println!("Packet {} -------------------------- Length {}",
                        packetNum, packet.data.len());
                    match SlicedPacket::from_ethernet(&packet.data) {
                        Err(value) => println!("Err {:?}", value),
                        Ok(value) => {
                            if let Some(etherparse::TransportSlice::Tcp(tcp)) = value.transport{
                                let srcPort = tcp.source_port();
                                let dstPort = tcp.destination_port();
                                let payload = tcp.payload();
                                println!("Payload: {:?}, src: {:?}, dst: {:?}",
                                    payload, srcPort, dstPort);
                            }
                        }
                    };
                },
                _ => {
                    println!("Other");
                }
            };
            packetNum+=1;
    }
}
