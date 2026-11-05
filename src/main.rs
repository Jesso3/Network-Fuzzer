use axum::{Form, Router, response::{Html, IntoResponse, Redirect, Response}, routing::get};
use askama::{self, Template};
use tower_http::services::ServeDir;
use serde::Deserialize;

use std::fs::File;
use pcap_file::pcapng::{Block::InterfaceStatistics, Block::EnhancedPacket, PcapNgReader};

#[tokio::main]

async fn main(){
    let listener = tokio::net::TcpListener::bind("127.0.0.1:8000").await.unwrap();

    let server_dir = ServeDir::new("static");

    let app = Router::new()
        .route("/", get(home))
        .route("/sign-up", get(signup).post(post_signup))
        .route("/contact", get(contact))
        .route("/upload", get(contact))
        .route("/flow", get(flow))
        .route("/packet", get(packet))
        .nest_service("/static", server_dir);

    axum::serve(listener, app).await.unwrap();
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

async fn flow() -> Response {
    let fileName = String::from("httptest.pcapng");
    let packetLength = readPcapng(fileName);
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



fn readPcapng(fileName: String) -> i32{
    let file_in = File::open(fileName).expect("Error opening file");
    let mut pcapng_reader = PcapNgReader::new(file_in).unwrap();
    let mut num: i32 = 0;

    // Read test.pcapng
    while let Some(block) = pcapng_reader.next_block() {
        num+=1;
        //println!("This is block: {:?}", block);
        // Check if there is no error
        let block = block.unwrap();
        //println!("{:?}", block);

            match block{
                InterfaceStatistics(stats) => {
                   // println!("Statistics: {:?}", stats);
                },
                EnhancedPacket(packet) => {
                    //println!("packet: {:?}", packet);
                    //numArr2Bytes(&packet.data);
                },
                _ => {
                    //println!("Other");
                }
        };
    }
    num
}
