use sanctum_core::SecretKey32;

#[test]
fn secret_debug_is_redacted() {
    assert_eq!(
        format!("{:?}", SecretKey32::from_bytes([7; 32])),
        "SecretKey32(***)"
    );
}

#[test]
fn random_keys_differ() {
    let a = SecretKey32::random();
    let b = SecretKey32::random();
    assert_ne!(a.expose(), b.expose());
    assert!(a != b);
}

#[test]
fn from_bytes_roundtrips_through_expose() {
    let key = SecretKey32::from_bytes([42; 32]);
    assert_eq!(key.expose(), &[42u8; 32]);
}

#[test]
fn equality_compares_all_bytes() {
    let a = SecretKey32::from_bytes([1; 32]);
    let b = SecretKey32::from_bytes([1; 32]);
    assert!(a == b);

    // A difference in the very last byte must be detected.
    let mut bytes = [1u8; 32];
    bytes[31] = 2;
    assert!(a != SecretKey32::from_bytes(bytes));

    // ...and so must one in the very first byte.
    let mut bytes = [1u8; 32];
    bytes[0] = 2;
    assert!(a != SecretKey32::from_bytes(bytes));
}

#[test]
fn core_error_is_a_std_error_with_messages() {
    use sanctum_core::CoreError;

    fn assert_error<E: std::error::Error + Send + Sync + 'static>() {}
    assert_error::<CoreError>();

    assert_eq!(
        CoreError::Malformed("bad envelope".into()).to_string(),
        "malformed data: bad envelope"
    );
    assert_eq!(CoreError::WrongPassword.to_string(), "wrong password");
    // Decrypt must not reveal why decryption failed.
    assert_eq!(CoreError::Decrypt.to_string(), "decryption failed");
}
