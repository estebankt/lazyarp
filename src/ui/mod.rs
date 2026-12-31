pub mod app_ui;
mod device_details;
mod device_list;
mod log_pane;
mod text;

use chrono::{DateTime, Local, Utc};

/// The time in the user's time zone, with the date unless it is today.
fn local_time(time: DateTime<Utc>) -> String {
    let time = time.with_timezone(&Local);
    let format = match time.date_naive() == Local::now().date_naive() {
        true => "%H:%M:%S",
        false => "%Y-%m-%d %H:%M",
    };
    time.format(format).to_string()
}
