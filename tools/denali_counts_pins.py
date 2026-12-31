"""Single CPU S049: field-only byte ranges, from the two identical field images."""
from denali_vm_tcg import SPLIT_PCS

IMAGE = '6c97d51865940b6779cfcb60e75b204594ff7ce6b7580d7ce4e27944f582d8e6'
FIRST = 'f5e13c8a0affa0fc836f3719c28985a6dcec83ef3aac084edd1e426866a6ace0'
PCS = (*SPLIT_PCS[:3], *(0xfffffff00bb8b70c,)*7, 0xfffffff00c299170)
BODIES = {
    '_arm_init': (0x52942e8, 3792, '18ae8196f3014770e8c0fb769e31d6c0223660ca37d63cba2b10aea7da086d9a'),
    '_denali_vm_mark': (0x4b8770c, 1296, '842f6a83ae8239e2564d9e40da64c22e4582c79596febb4ba014f19be3d8b9f4'),
    '_arm_vm_init': (0x4b8939c, 7756, '9da26a43e5eab4c12dccd018467e9ff0097cb0231409d3459b3605c43db6ba1b'),
    '_set_mmu_ttb_alternate': (0x4b9b5c8, 32, '82956abc46cbcea832e20b32df3950ed914cb4c40f76a9b264e8d1ed1b00ee15'),
    '_denali_field_render': (0x4b87de4, 656, '3d21d629a35033e76ce0aeea0a790ccf6b20a7df275e5decd1eb523aa9dffb85'),
    '_denali_field_observe': (0x4b90098, 260, '115ccc287eef9f06cf879411b4cacd0e597c35f43aeff156b5416762c726c651'),
    '_denali_field_mark': (0x4b92068, 44, '1a78dcde19c3629bd77641cdec047d6917b82ee8d2ed6e09d7de8424c999aea4'),
    '_denali_field_copied': (0x4b92094, 584, 'b158e5c3d4bebab3b2a106650125f4c723759bca3880c7d9e60d909bd26bf568'),
    '_denali_startup_mark': (0x49c0a84, 188, '708003c279cac68a30863f40b46abb81a79cfadf7a94c4e3d76596e9cd29c7e4'),
    '_denali_dispatch_arm': (0x49c0b40, 80, '54bae0e16541a3ccd7928d1f4cd9439ee234a7730c9a67327b7d23398da52421'),
    '_denali_dispatch_disarm': (0x49c0b90, 48, 'db0940cc1457686601f4f1561d85e78168a975d863a5d2e2b10c7798d679e9bc'),
    '_sleh_synchronous': (0x5296034, 2992, '337ca9289b5ceec3069d8eced63efaf9c38c146493323f4874e769626e352a58'),
    '_img4_interface_register': (0x50d1594, 64, '6802e6628c12cdc10192c22723e8da519eb506ccd86c33a0855cb8a2d4fe9370'),
    '_image4_v2_interface_register': (0x50d1618, 64, '16d1b8462018d23b12588461ddf489e35edb68660d67d53bf7d3ae8ee8f49393'),
    '_DebuggerTrapWithState': (0x49714d0, 440, 'db95b19d7479af2366a3b3730c8b33d6a772eb92e9bb56d20de59fcf7b7c24f8'),
    '_denali_request_observe': (0x4971688, 556, '2490c7726d6109eabdbae5b280e1c1046d9cfb5732f5f83cf046185e891fb8a9'),
    '_denali_reason_draw': (0x5212414, 572, '0896d799999765f6e42df8cb0029f3e3d92b1968626bd503afdcd8a257234419'),
    '_denali_reason_early': (0x5212650, 540, '93d278365f228117fbd93af5e66b49abd00711ef0e76ada9417a69af7e31a7a0'),
    '_denali_reason_putc': (0x521286c, 328, '3d43311b440477611e07208b5870767301d52d171d30d10f70f662124d1d789a'),
    '_denali_reason_begin': (0x52129b4, 216, '09eb23c1555970897eb298b9dfbfb324961232b28e15605ad877a0f09dace162'),
    '_denali_reason_end': (0x5212a8c, 84, '31f79b440ab4c4edc5ffbfd8bca66bac614666fd5df198e1f3886c94bdf84b09'),
    '_denali_return_save': (0x5212ae0, 44, '0977c97e877202c0076a9b7065438812e1653572b3f5efba006e7adffee976a4'),
    '_denali_return_note': (0x5212b0c, 44, '080b69de06c197ccf9b11156b9a297f0a7b25d38676f634aba24da5dd5643d7f'),
    '_denali_return_draw': (0x5212b38, 1276, 'aac1108eb0eea6130c6a996ecb59ff76a50557785f71bc308ecd7a25cf578042'),
    '__ZN6OSKext5startEb': (0x5092fd4, 2096, '3d0b41eaa528748f49f71ab06b32a708c815c40bf364eeb3dcd1270288c290a0'),
    '_kernel_bootstrap_thread': (0x52639e4, 1300, '3c00bdf2b1f22a0b3dae9306da8556a7f1cec76b25a074561bbabbbf090341b2'),
    '_mac_policy_initmach': (0x51f0e10, 88, '35dd8307def8ec767b8e0b049a4867eb8133effb6f114dccbebc2fa8777fc330'),
    '__ZN12KLDBootstrap22loadSecurityExtensionsEv': (0x531d438, 1076, '0fa39538186806dd4cdca8943cca2bf2ae14809a9624250e758f874a8a9792fd'),
    '_trust_cache_runtime_init': (0x4f38a94, 168, '101d5d0bacd173239e722a83dc88b40bea9deaf320a8f8495ab4deff2af6ccc9'),
    '_load_static_trust_cache': (0x4f39400, 1152, '93b8c299d8cfcee31b2a9ffc68c66f493f46e78e5973dd996665b322d171d845'),
    '_denali_status_draw': (0x4b87c1c, 456, 'e383082648a3137bae7a1fa3c9e55dbed1f777276828870dfc7086d6965e7ee8'),
    '_kernel_startup_initialize_upto': (0x52635d0, 304, '444fe5ee09beeb7a169a7618dc8cd77b5c7b38de7b8bce5f31ed3aa0542f2603'),
    '_OSKextRemoveKextBootstrap': (0x50b84a0, 8, '93c02d86fc5e7e02b250e09cab74b2beb4af6823a157b28aac306a8d423c50b4'),
    '__ZN6OSKext19removeKextBootstrapEv': (0x5084ad0, 940, '112906b448cc66431390ceee8061cdb6703e6d0caa19075a2bde96d87d173a9d'),
    '_machine_lockdown': (0x4b97ef4, 104, 'aac1b81978dddb64c0ce37837e277ca174747fb600cb548749bb72f12393fcac'),
    '_arm_vm_prot_finalize': (0x4b8924c, 336, 'f37f683a452561730aeebb3d831c0dc96f733b0f1512863650325dabdec15386'),
    '_PE_lockdown_iokit': (0x51ee170, 40, '27b668f28d88809f43c37fb975666751bf07117895ce2b5a33854a7bb2ead13f'),
    '_StartIOKitMatching': (0x50e9770, 172, 'e73caf087a5f8ffb5e4d450998f39a50bbc5bf6722254a28131e24d5fd720fe1'),
    '_ml_static_mfree': (0x4b9a18c, 736, 'b6d55e045c6c248d9fd6ab703dae74ff096be1c93cbae3d12d066c8449cac936'),
}
CHECKS = tuple(BODIES.values())
