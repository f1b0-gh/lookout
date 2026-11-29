use lo_executor::launch::{Binding, Launch, Request};

#[test]
fn optional_profiles_do_not_inflate_every_request_and_launch() {
    println!(
        "Binding={} Request={} Launch={}",
        std::mem::size_of::<Binding>(),
        std::mem::size_of::<Request>(),
        std::mem::size_of::<Launch>()
    );
    assert!(std::mem::size_of::<Binding>() <= 200);
    assert!(std::mem::size_of::<Request>() <= 272);
    assert!(std::mem::size_of::<Launch>() <= 336);
}

#[test]
fn optional_io_mapping_and_limits_remain_boxed() {
    assert!(std::mem::size_of::<lo_executor::resources::Profile>() <= 112);
    assert!(std::mem::size_of::<lo_executor::resources::Limits>() <= 40);
}
