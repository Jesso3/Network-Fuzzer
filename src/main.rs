use axum::{Form, Router, response::{Html, IntoResponse, Redirect, Response}, routing::get};
use askama::{self, Template};
use tower_http::services::ServeDir;
use serde::Deserialize;

#[tokio::main]

async fn main(){
    let listener = tokio::net::TcpListener::bind("127.0.0.1:8000").await.unwrap();

    let server_dir = ServeDir::new("static");

    let app = Router::new()
        .route("/", get(home))
        .route("/sign-up", get(signup).post(post_signup))
        .route("/contact", get(contact))
        .route("/upload", get(contact))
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

#[derive(Template)]
#[template(path="pages/home.html")]

struct HomeTemplate {}

#[derive(Template)]
#[template(path="pages/sign-up.html")]
struct SignupTemplate {}

#[derive(Template)]
#[template(path="pages/contact.html")]
struct ContactTemplate {}

#[derive(Deserialize)]
struct User{
    email: String,
    password: String
}



