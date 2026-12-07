use axum::{Form, Json, Router, extract::{Multipart, State, Path}, http::StatusCode, response::{Html, IntoResponse, Redirect, Response}, routing::{get, post}};
use askama::{self, Template};
use tokio::sync::broadcast;
use tower_http::services::ServeDir;
use serde::{Deserialize, Serialize};
//use serde_json::Result;

use std::{fs::{self, File}, io::Cursor, sync::{Arc, Mutex}};
use pcap_file::pcapng::{Block::InterfaceStatistics, Block::EnhancedPacket, PcapNgReader};
use etherparse::{SlicedPacket, TransportSlice};
use packet_parser::{LinkType, parse};

use rusqlite::{Connection, Result, params};

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Packet{
    id: i64,
    seq: i64,
    ack: i64,
    protocol: String,
    src: String,
    srcPort: String,
    dst: String,
    dstPort: String,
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
        seq INTEGER,
        ack INTEGER,
        protocol TEXT NOT NULL,
        src TEXT NOT NULL,
        srcPort TEXT NOT NULL,
        dst TEXT NOT NULL,
        dstPort TEXT NOT NULL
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
        .route("/packet/{packetID}", get(packetID))
        .route("/jsonData/{fileID}", get(jsonData))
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


async fn jsonData(State(state): State<AppState>, Path(fileID): Path<i64>) -> Result<Json<Vec<Packet>>, StatusCode> {

    let conn = state.conn.lock().unwrap();
    let output = match displayFilePackets(&conn, fileID){
        Ok(out) => {
            Json(out)
        },
        Err(e) => {
            eprintln!("Error occuered: {}", e);
            return Err(StatusCode::INTERNAL_SERVER_ERROR)
        }
    };
    Ok(output)
}


#[axum::debug_handler]
async fn upload_file(State(state): State<AppState>, mut multipart: Multipart) {
    let mut output = String::new();

    while let Some(mut field) = multipart.next_field().await.unwrap() {
        //let name = field.name().unwrap().to_string();
        let name = field.file_name().unwrap().to_string();
        println!("balright name: {}", name);
        let data = field.bytes().await.unwrap();
        let conn = state.conn.lock().unwrap();

        println!("Length of `{}` is {} bytes", name, data.len());
        let cursor = Cursor::new(data.to_vec());

        let _ = readPcapng(&conn, &name, Some(cursor));
    }
    //Ok(())
    //Redirect::to("/jsonData").into_response()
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
    let conn = state.conn.lock().unwrap();
    let packetLength =  match getFileLengthByID(&conn, 1){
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
    let htmlString = PacketTemplate{packetID: -1 as i64}.render().unwrap();

    Html(htmlString).into_response()
}

async fn packetID(State(state): State<AppState>, Path(packetID): Path<i64>) -> Response {
    let mut htmlString = PacketTemplate{packetID}.render().unwrap();
    let conn = state.conn.lock().unwrap();

    let packet = displayPacket(&conn, packetID).unwrap();
    htmlString = format!("{:?}", packet).into();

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
struct PacketTemplate {
    packetID: i64
}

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

fn getFileLengthByID(conn: &Connection, fileID: i64) -> Result<i64>{
    let packet_count: i64 = conn.query_row(
        "SELECT COUNT(*) FROM packets WHERE fileID = ?1",
        [fileID],
        |row| row.get(0),
    )?;
    Ok(packet_count)
}

fn getFileLength(conn: &Connection, fileName: &str) -> Result<i64> {
    let file_id = match getFileID(conn, fileName){
        Ok(fileID) => fileID,
        Err(e) => {
            eprintln!("Error getting fileID: {}", e);
            -1
        }
    };
    getFileLengthByID(conn, file_id)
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

    let mut seq: i64 = -1;
    let mut ack: i64 = -1;

    while let Some(block) = pcapng_reader.next_block() {
        let block = block.unwrap();
        println!("on block");
        //println!();
        seq = -1;
        ack = -1;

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
                            println!("net: {:?}", value);
                            if let Some(etherparse::TransportSlice::Tcp(tcp)) = value.transport{
                                seq = tcp.sequence_number() as i64;
                                ack = tcp.acknowledgment_number() as i64;
                            }
                        }
                    };
                    let flow = parse(LinkType::ETHERNET, &packet.data).unwrap();
                    match parse(LinkType::ETHERNET, &packet.data){
                        Err(value) => {
                            eprintln!("Error occured with flow: {}", value);
                        },
                        Ok(flow) => {
                            let link = flow.data_link;
                            let internet = flow.internet;
                            let transport = flow.transport;
                            let application = flow.application;

                            let mut protocol = "";
                            let mut srcPort: i64 = -1;
                            let mut dstPort: i64 = -1;
                            let mut src = "0.0.0.0".to_string();
                            let mut dst = "0.0.0.0".to_string();

                            if transport != None {
                                srcPort = transport.as_ref().unwrap().source_port.unwrap() as i64;
                                dstPort = transport.as_ref().unwrap().destination_port.unwrap() as i64;
                            }

                            if internet != None {
                                protocol = internet.as_ref().unwrap().protocol_name;
                                src = internet.as_ref().unwrap().source.unwrap().to_string();
                                dst = internet.as_ref().unwrap().destination.unwrap().to_string();
                            }
                            println!("seq: {:?}, ack: {:?}", seq, ack);

                            conn.execute(
                                "INSERT OR IGNORE INTO packets (fileID, src, srcPort, dst, dstPort, protocol, seq, ack) 
                                VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8) ",
                                params![file_id, src, srcPort as i64, dst, dstPort as i64, protocol, seq, ack]
                            )?; 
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

fn displayFilePackets(conn: &Connection, fileID: i64) -> Result<Vec<Packet>> {
    let mut stmt = conn.prepare(
        "SELECT id, srcPort, dstPort, seq, src, dst, protocol, ack FROM packets WHERE fileID = ?1",
    )?;

    let packets = stmt
        .query_map([fileID], |row| {
            Ok(Packet {
                id: row.get(0)?,
                srcPort: row.get(1)?,
                dstPort: row.get(2)?,
                seq: row.get(3)?,
                src: row.get(4)?,
                dst: row.get(5)?,
                protocol: row.get(6)?,
                ack: row.get(7)?,
            })
        })?                                  // query_map itself returns a Result
        .collect::<Result<Vec<_>, _>>()?;    // then turn the row results into one Result<Vec>

    println!("{:?}", Json(packets.clone()));
    Ok(packets)
}

fn displayPacket(conn: &Connection, packetID: i64) -> Result<Vec<Packet>> {
    let mut stmt = conn.prepare(
        "SELECT srcPort, dstPort, seq, src, dst, protocol, ack FROM packets WHERE id = ?1",
    )?;

    let packet = stmt
        .query_map([packetID], |row| {
            Ok(Packet {
                id: packetID,
                srcPort: row.get(0)?,
                dstPort: row.get(1)?,
                seq: row.get(2)?,
                src: row.get(3)?,
                dst: row.get(4)?,
                protocol: row.get(5)?,
                ack: row.get(6)?,
            })
        })?                                  // query_map itself returns a Result
        .collect::<Result<Vec<_>, _>>()?;    // then turn the row results into one Result<Vec>

    println!("{:?}", Json(packet.clone()));
    Ok(packet)
}
