# BusyBox awk. Inputs names, picks, ranked, history. No subscription URLs.
FILENAME=="names" {key[FNR+36999]="@" $0;next}
FILENAME=="picks" {if ($1 in key) active[key[$1]]=1; next}
FILENAME=="ranked" && $1 in key && $3>0 {
    port=0+$1
    valid[port]=$0; ms[port]=$3*1000
    next
}
FILENAME=="history" && NF==3 && $1<=ts && $1>ts-86400 && ($3 in active) {
    k=$3; w=3600/(3600+ts-$1)
    total[k]+=w
    if ($2<=0) fail[k]+=w
    else {good[k]+=w; sum[k]+=w*$2; sq[k]+=w*$2*$2}
}
END {
    for (p in valid) {
        k=key[p]; v=ms[p]
        if (good[k]>0) {
            avg=sum[k]/good[k]
            variance=sq[k]/good[k]-avg*avg
            v=0.7*v+0.3*avg+0.25*(variance>0?variance/(avg+1):0)
        }
        v+=2500*fail[k]/(total[k]+3)
        print v,valid[p]
    }
    for (p in key) if (key[p] in active)
        printf "%s\t%d\t%s\n",ts,ms[p]+0,key[p] >>"observations"
}
