"""Static checks for the single-core S046 diagnostic; not the diskless C2 sibling."""
from denali_vm_tcg import SPLIT_PCS

IMAGE = '612d5d2eb6aef56c1b66309b01e5fbf6cd01ca824fd87675c8736af1f3c461e8'
FIRST = '4d7e5319183a07a9b9131cec2e348dfc9ab026afe29f1e69b4dda495fd2858b6'
PCS = (*SPLIT_PCS[:3], *(0xfffffff00bb8b70c,)*7, 0xfffffff00c299024)
CHECKS = (
    (0x529419c, 3792, '523f2b2fa560d3cfad669fbc2291c5a278264dfed0fa57d5d243e30a18bbbb67'),  # _arm_init
    (0x4b8770c, 1272, 'e1fa895bb4292b844452cbb2f6092533cd85de8c1721eedcf2e4b3b686f826fe'),  # _denali_vm_mark
    (0x4b89384, 7756, '330afd4671d975f26b95fd75b7f03174559c67064dd495859843a7dcf7a63e87'),  # _arm_vm_init
    (0x4b9b5b0, 32, '912ebc9d63928178b3b30805590aab0488b43cda9a89b4372d89b0ccdced371b'),  # TTB
    (0x4b87dcc, 656, '3d21d629a35033e76ce0aeea0a790ccf6b20a7df275e5decd1eb523aa9dffb85'),  # _denali_field_render
    (0x4b90098, 260, '115ccc287eef9f06cf879411b4cacd0e597c35f43aeff156b5416762c726c651'),  # _denali_field_observe
    (0x4b92068, 44, '1a78dcde19c3629bd77641cdec047d6917b82ee8d2ed6e09d7de8424c999aea4'),  # _denali_field_mark
    (0x4b92094, 584, 'b158e5c3d4bebab3b2a106650125f4c723759bca3880c7d9e60d909bd26bf568'),  # _denali_field_copied
    (0x49c0a84, 172, '053a0f0083630304bbe0854cb72f50657368b1353a3bb99f5fbc28791aae4806'),  # _denali_startup_mark
    (0x49c0b30, 80, '54bae0e16541a3ccd7928d1f4cd9439ee234a7730c9a67327b7d23398da52421'),  # _denali_dispatch_arm
    (0x49c0b80, 48, '12df3d998a1137b8514eaeb75f7e5a08b0ae1e1e76211451e9976425b87f5738'),  # _denali_dispatch_disarm
    (0x5295ee8, 2992, '05225ebafa666a8bc24f2aaa4029cef60e9ddba1b046e183add494380b1147fd'),  # _sleh_synchronous
    (0x50d1594, 64, '0f87fd06aa5c421249a6242befc72cb35109c8c137443e15393a50c7f549e3d2'),  # _img4_interface_register
    (0x50d1618, 64, '42f81339813ff7797e5a28b765a3202007d95fc346890614b9602ef31d0bd6c5'),  # _image4_v2_interface_register
    (0x49714d0, 440, '408ae9bbddb2108305475ad30f65f57d9327e348cf5aa39b8d70ff8530e86266'),  # _DebuggerTrapWithState
    (0x4971688, 556, '2490c7726d6109eabdbae5b280e1c1046d9cfb5732f5f83cf046185e891fb8a9'),  # _denali_request_observe
    (0x5212414, 572, '58a694d6c68f39c635492ffe24c135f14f0357aed1a557b2f281f6779fb7a437'),  # _denali_reason_draw
    (0x5212650, 540, '93d278365f228117fbd93af5e66b49abd00711ef0e76ada9417a69af7e31a7a0'),  # _denali_reason_early
    (0x521286c, 328, '3d43311b440477611e07208b5870767301d52d171d30d10f70f662124d1d789a'),  # _denali_reason_putc
    (0x52129b4, 216, '09eb23c1555970897eb298b9dfbfb324961232b28e15605ad877a0f09dace162'),  # _denali_reason_begin
    (0x5212a8c, 84, '31f79b440ab4c4edc5ffbfd8bca66bac614666fd5df198e1f3886c94bdf84b09'),  # _denali_reason_end
    (0x5212ae0, 44, '0977c97e877202c0076a9b7065438812e1653572b3f5efba006e7adffee976a4'),  # _denali_return_save
    (0x5212b0c, 44, '080b69de06c197ccf9b11156b9a297f0a7b25d38676f634aba24da5dd5643d7f'),  # _denali_return_note
    (0x5212b38, 944, '497f0d6432a2efbd98e285a9f89d89e467e3efeb49446bbe17816cf8bb99ab10'),  # _denali_return_draw
    (0x5092fd4, 2096, 'be1a82cdf0f79cb020cee567636362660a49a308ea8b24bccbd4142608d3d4d8'),  # __ZN6OSKext5startEb
    (0x5263898, 1300, '3efa8e4c4abd55bfdbed24851d86303fb76406a04dbdf6bdb91d925c500900dd'),  # _kernel_bootstrap_thread
    (0x51f0e10, 88, '35dd8307def8ec767b8e0b049a4867eb8133effb6f114dccbebc2fa8777fc330'),  # _mac_policy_initmach
    (0x531d438, 1076, 'db03822293e1429ccfcadf7b738b4ca61dce05d61aa984fc455b949e2c229f04'),  # __ZN12KLDBootstrap22loadSecurityExtensionsEv
    (0x4f38a94, 168, '5044a638bf472fba165afdf1a627d1a8304ad7e7bf8c0c114eedc0b96755667c'),  # _trust_cache_runtime_init
    (0x4f39400, 1152, '89d0dc67745ff61b875ce885e6c42fed89c00e45e4fb90a456197a0054633abe'),  # _load_static_trust_cache
    (0x4b87c04, 456, 'db9591ef11d56ec21fc4fc4bd4a1c6fcf442be76f3db00ed8bf6ced8102fbbff'),  # _denali_status_draw
)
