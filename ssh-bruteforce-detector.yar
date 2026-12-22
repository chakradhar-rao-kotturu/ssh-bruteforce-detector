rule ssh_repeated_failures
{
    meta:
        description = "5 or more failed SSH logins in this file"
    strings:
        $fail = /Failed password for [^\n]{1,60} from [0-9.]{7,15}/
    condition:
        #fail >= 5
}