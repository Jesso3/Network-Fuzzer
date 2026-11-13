use axum::{Form, Router, extract::State, response::{Html, IntoResponse, Redirect, Response}, routing::get};
use askama::{self, Template};
use tokio::sync::broadcast;
use tower_http::services::ServeDir;
use serde::Deserialize;

use std::{fs::File, sync::{Arc, Mutex}};
use pcap_file::pcapng::{Block::InterfaceStatistics, Block::EnhancedPacket, PcapNgReader};
use etherparse::{SlicedPacket, TransportSlice};

use rusqlite::{Connection, Result};

#[derive(Clone, Debug)]
struct Packet{
    id: usize,
    src: String,
    dst: String,
    protocol: String,
    length: i32,
}

#[derive(Clone)]
struct AppState{
    conn: Arc<Mutex<Connection>>,
}

#[tokio::main]
async fn main() -> Result<()>{
    let conn = Connection::open("database.db")?;

    let _ = conn.execute("
        CREATE TABLE IF NOT EXISTS files(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        fileName TEXT NOT NULL
        )",
        []
    );

    let _ = conn.execute("
        CREATE TABLE IF NOT EXISTS packets(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        fileID INTEGER,
        src TEXT NOT NULL,
        dst TEXT NOT NULL
        )",
        []
    );

    let state = AppState{
        conn: Arc::new(Mutex::new(conn)),
    };

    let listener = tokio::net::TcpListener::bind("127.0.0.1:8000").await.unwrap();

    let server_dir = ServeDir::new("static");

    let app = Router::new()
        .route("/", get(home))
        .route("/sign-up", get(signup).post(post_signup))
        .route("/contact", get(contact))
        .route("/upload", get(contact))
        .route("/flow", get(flow))
        .route("/packet", get(packet))
        .nest_service("/static", server_dir)
        .with_state(state);

    axum::serve(listener, app).await.unwrap();
    Ok(())
}

async fn home() -> Response {
    let htmlString = HomeTemplate{}.render().unwrap();

    Html(htmlString).into_response()
}

async fn post_signup(Form(user_form): Form<User>) -> Response {

    println!("email: {}, password: {}", user_form.email, user_form.password);
    Redirect::to("/").into_response()
}


async fn signup() -> Response {
    let htmlString = SignupTemplate{}.render().unwrap();

    Html(htmlString).into_response()
}

async fn contact() -> Response {
    let htmlString = ContactTemplate{}.render().unwrap();

    Html(htmlString).into_response()
}

async fn flow(State(state): State<AppState>) -> Response {
    let fileName = String::from("httptest.pcapng");
    let conn = state.conn.lock().unwrap();
    let packetLength = readPcapng(&conn, fileName);
    let htmlString = FlowTemplate{ length : packetLength }.render().unwrap();

    Html(htmlString).into_response()
}

async fn packet() -> Response {
    let htmlString = PacketTemplate{}.render().unwrap();

    Html(htmlString).into_response()
}

#[derive(Template)]
#[template(path="pages/home.html")]

struct HomeTemplate {}

#[derive(Template)]
#[template(path="pages/sign-up.html")]
struct SignupTemplate {}

#[derive(Template)]
#[template(path="pages/contact.html")]
struct ContactTemplate {}

#[derive(Template)]
#[template(path="pages/flow.html")]
struct FlowTemplate {
    length: i32
}

#[derive(Template)]
#[template(path="pages/packet.html")]
struct PacketTemplate {}

#[derive(Deserialize)]
struct User{
    email: String,
    password: String
}



fn readPcapng(conn: &Connection, fileName: String) -> i32{
    let mut packetNum: i32 = 0;
    let file_in = File::open(&fileName).expect("Error opening file");
    let mut pcapng_reader = PcapNgReader::new(file_in).unwrap();
    let mut nummm: i32 = 0;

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
    println!("{}", &fileName);
    // Read test.pcapng
    nummm
}
