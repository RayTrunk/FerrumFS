#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use iced::{Size, window};

use ferrumfs::ui::FerrumApp;

fn main() -> iced::Result {
    iced::application(FerrumApp::title, FerrumApp::update, FerrumApp::view)
        .subscription(FerrumApp::subscription)
        .theme(FerrumApp::theme)
        .window(window::Settings {
            size: Size::new(1240.0, 780.0),
            min_size: Some(Size::new(900.0, 560.0)),
            ..Default::default()
        })
        .run_with(FerrumApp::new)
}
