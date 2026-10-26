use std::fs::File;
use pcap_file::pcapng::{Block::InterfaceStatistics, Block::EnhancedPacket, PcapNgReader};

fn numArr2Bytes(nums: &[u8]){
    for num in nums{
        print!("{}", *num as char);
    }
    println!();
}

fn main(){
    let file_in = File::open("httptest.pcapng").expect("Error opening file");
    let mut pcapng_reader = PcapNgReader::new(file_in).unwrap();

    // Read test.pcapng
    while let Some(block) = pcapng_reader.next_block() {
        println!("This is block: {:?}", block);
        // Check if there is no error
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
                },
                _ => {
                    println!("Other");
                }
        };
    }
}
