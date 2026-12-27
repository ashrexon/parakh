rule parakh_eicar_test_string : test_fixture
{
    meta:
        description = "Standard harmless EICAR anti-malware test string"
        license = "Apache-2.0"
    strings:
        $eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    condition:
        $eicar
}
