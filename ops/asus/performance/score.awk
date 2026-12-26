# BusyBox awk. Plan from reviewed region-map only. Rank only live successes.
# Keys are provider-qualified names, never transient listener numbers.
FILENAME=="names" {key[FNR+36999]="@" $0;next}
FILENAME=="region-map" && $1 in key {region[$1]=$2;active[key[$1]]=1;next}
FILENAME=="picks" {if ($1 in key) active[key[$1]]=1; next}
FILENAME=="ranked" && $1 in key && $3>0 {
    port=0+$1
    valid[port]=$0; ms[port]=$3*1000
    next
}
FILENAME=="history" && NF==3 && $1<=ts && $1>ts-86400 && ($3 in active) {
    k=$3; w=3600/(3600+ts-$1)
    if ($1-last[k]>10800) streak[k]=0
    last[k]=$1; total[k]+=w
    if ($2<=0) {fail[k]+=w;streak[k]++}
    else {
        good[k]+=w; sum[k]+=w*$2; sq[k]+=w*$2*$2
        count[k]++;streak[k]=0;success[k]=$1
    }
}
function spread(v,   x,i) {
    if (v<=0) return 0
    x=1000
    for (i=0;i<16;i++) x=(x+v/x)/2
    return x
}
function emit(p) {
    if (p in chosen || !(p in region)) return
    print p
    chosen[p]=1; used[region[p]]=1; size++
}
function plan(   p,k,best,base,cost,pause,oldest,oldtime) {
    for (p in region) {
        k=key[p]
        pause=(streak[k]>=3 ? 3600 : (streak[k]==2 ? 1800 : 0))
        if (pause && ts-last[k]<pause) {
            if (!oldest || last[k]<oldtime) {oldtime=last[k];oldest=p}
            continue
        }
        # Tiny rotating tie break for unseen or equally old candidates.
        age[p]=last[k]+((p*7919+ts)%10007)/10007
        if (count[k]>=2 && !streak[k] && ts-success[k]<=21600)
            merit[p]=avg[k]+penalty[k]
    }
    emit(current)
    # Up to four proven slots including the incumbent. Prefer a second region.
    while (size<4) {
        best=0
        for (p in merit) if (!(p in chosen)) {
            cost=merit[p]+((region[p] in used) ? 220 : 0)
            if (!best || cost<base) {best=p;base=cost}
        }
        if (!best) break
        emit(best)
    }
    # Rotate remaining slots oldest first. Never fill them with cooling nodes.
    while (size<6) {
        best=0
        for (p in age) if (!(p in chosen) && (!best || age[p]<age[best])) best=p
        if (!best) break
        emit(best)
    }
    if (!size && oldest) emit(oldest)
}
END {
    for (k in active) {
        if (good[k]>0) {
            avg[k]=sum[k]/good[k]
            variance=sq[k]/good[k]-avg[k]*avg[k]
            jitter[k]=spread(variance)
        }
        penalty[k]=0.35*jitter[k]+2500*fail[k]/(total[k]+3)+200*(streak[k]>3?3:streak[k])
    }
    if (mode=="plan") {plan();exit}
    for (p in valid) {
        k=key[p]; v=ms[p]
        if (good[k]>0) v=0.7*v+0.3*avg[k]
        print v+penalty[k],valid[p]
    }
    for (p in key) if (key[p] in active)
        printf "%s\t%d\t%s\n",ts,ms[p]+0,key[p] >>"observations"
}
