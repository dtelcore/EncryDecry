#[test]
fn wire_sizes_match_the_specification() {
    assert_eq!(netcon_v4::M1_LEN, 8906);
    assert_eq!(netcon_v4::M2_LEN, 25165);
    assert_eq!(netcon_v4::RECORD_LEN, 4096);
    assert_eq!(netcon_v4::M2A_LEN, 17802);
    assert_eq!(netcon_v4::IDBOX_LEN, 7331);
}
