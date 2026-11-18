use axum::{Form, Json, Router, extract::{State, Multipart}, response::{Html, IntoResponse, Redirect, Response}, routing::{get, post}};
use askama::{self, Template};
use tokio::sync::broadcast;
use tower_http::services::ServeDir;
use serde::Deserialize;

use std::{fs::{self, File}, io::Cursor, sync::{Arc, Mutex}};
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

#[derive(Deserialize)]
struct FileRequest{
    filePath: String,
}


#[tokio::main]
async fn main() -> Result<()>{
    let conn = Connection::open("database.db")?;

    let _ = conn.execute("
        CREATE TABLE IF NOT EXISTS files(
        id INTEGER PRIMARY KEY,
        fileName TEXT NOT NULL UNIQUE
        )",
        []
    )?;

    let _ = conn.execute("
        CREATE TABLE IF NOT EXISTS packets(
        id INTEGER PRIMARY KEY,
        fileID INTEGER,
        src TEXT NOT NULL,
        dst TEXT NOT NULL
        )",
        []
    )?;

    let state = AppState{
        conn: Arc::new(Mutex::new(conn)),
    };

    let listener = tokio::net::TcpListener::bind("127.0.0.1:8000").await.unwrap();

    let server_dir = ServeDir::new("static");

    let app = Router::new()
        .route("/", get(home))
        .route("/sign-up", get(signup).post(post_signup))
        .route("/contact", get(contact))
        .route("/upload", post(upload_file))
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

#[axum::debug_handler]
async fn upload_file(State(state): State<AppState>, mut multipart: Multipart) -> String {
    let mut output = String::new();

    while let Some(mut field) = multipart.next_field().await.unwrap() {
        let name = field.name().unwrap().to_string();
        let data = field.bytes().await.unwrap();
        let conn = state.conn.lock().unwrap();

        println!("Length of `{}` is {} bytes", name, data.len());
        let cursor = Cursor::new(data.to_vec());

        let _ = readPcapng(&conn, &name, Some(cursor));
    }
    "balright".into()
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
    let _ = readPcapng(&conn, &fileName, None);
    let packetLength =  match getFileLength(&conn, &fileName){
        Ok(Length) => Length,
        Err(e) => {
            eprintln!("Error getting the length of file: {}", e);
            -1
        }
    };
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
    length: i64
}

#[derive(Template)]
#[template(path="pages/packet.html")]
struct PacketTemplate {}

#[derive(Deserialize)]
struct User{
    email: String,
    password: String
}

fn getFileID(conn: &Connection, fileName: &str) -> Result<i64> {
    let file_id: i64 = conn.query_row(
        "SELECT id FROM files WHERE fileName = ?1",
        [fileName],
        |row| row.get(0),
    )?;
    Ok(file_id)
}

fn getFileLength(conn: &Connection, fileName: &str) -> Result<i64> {
    let file_id = match getFileID(conn, fileName){
        Ok(fileID) => fileID,
        Err(e) => {
            eprintln!("Error getting fileID: {}", e);
            -1
        }
    };

    let packet_count: i64 = conn.query_row(
        "SELECT COUNT(*) FROM packets WHERE fileID = ?1",
        [file_id],
        |row| row.get(0),
    )?;
    Ok(packet_count)
}

fn deletePackets(conn: &Connection, fileID: i64) -> Result<()>{
    conn.execute(
        "DELETE FROM packets WHERE fileID = ?1",
        [fileID]
    )?;
    Ok(())
}


fn readPcapng(conn: &Connection, fileName: &str, cursor: Option<Cursor<Vec<u8>>>) -> Result<()>{
    let input = match cursor {
        Some(c) => c,
        None => {
            let bytes = fs::read(fileName).expect("Failed to read file");
            Cursor::new(bytes)
        }
    };

    let mut pcapng_reader = PcapNgReader::new(input).unwrap();

    conn.execute("
        INSERT OR IGNORE INTO files (fileName) VALUES (?1)",
        [fileName]
    );

    let file_id = match getFileID(conn, fileName){
        Ok(fileID) => {
            fileID
        },
        Err(e) => {
            eprintln!("Error with getting fileID: {}", e);
            -1
        }
    };

    deletePackets(conn, file_id);

    while let Some(block) = pcapng_reader.next_block() {
        let block = block.unwrap();
        //println!();

            match block{
                InterfaceStatistics(stats) => {
                    //println!("Statistics: {:?}", stats);
                },
                EnhancedPacket(packet) => {
                    //println!("packet: {:?}", packet);
                    //numArr2Bytes(&packet.data);
                    match SlicedPacket::from_ethernet(&packet.data) {
                        Err(value) => println!("Err {:?}", value),
                        Ok(value) => {
                            if let Some(etherparse::TransportSlice::Tcp(tcp)) = value.transport{
                                let srcPort = tcp.source_port();
                                let dstPort = tcp.destination_port();
                                let payload = tcp.payload();
                                conn.execute(
                                    "INSERT INTO packets (fileID, src, dst) VALUES (?1, ?2, ?3) ",
                                    [file_id, srcPort as i64, dstPort as i64]
                                )?; 
                                //println!("Payload: {:?}, src: {:?}, dst: {:?}",
                                  //  payload, srcPort, dstPort);
                            }
                        }
                    };
                },
                _ => {
                    //println!("Other");
                }
            };
    }
    Ok(())
}
