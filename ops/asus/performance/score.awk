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
# Use body throughput only: Codex TTFB is already a separate term.
# Approximate additional transfer cost for 512 KiB vs 12 Mbps.
# Decay at 24h, expire at 48h. No Internet or speed data required.
function speeds(    sig,line,f,k,ageSec,w,mbps,t) {
    if ((getline sig < "generation")<=0 || length(sig)!=32) return
    close("generation")
    while ((getline line < "speed")>0) {
        if (split(line,f,"\t")!=5 || f[5]!=sig || !(f[4] in active)) continue
        if (f[1]!~/^[0-9]+$/ || f[3]!~/^[0-9]+[.][0-9]+$/ || f[3]<=0) continue
        ageSec=ts-f[1]
        if (ageSec<0 || ageSec>=172800) continue
        k=f[4];w=1/(1+ageSec/21600)
        weight[k]+=w;mbsum[k]+=w*f[3]
        if (f[1]>fresh[k]) fresh[k]=f[1]
    }
    close("speed")
    for(k in weight){
        mbps=mbsum[k]/weight[k]
        t=4194.304/mbps-349.525
        t=(t>480?480:(t< -180?-180:t))
        ageSec=ts-fresh[k]
        transfer[k]=t*(ageSec<86400?1:(172800-ageSec)/86400)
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
    occupied[endpoint[p]]=1
    chosen[p]=1; used[region[p]]=1; size++
}
function plan(   p,k,best,base,cost,pause,oldest,oldtime,line,pair) {
    # Do not let two subscriptions crowd out independent backup paths.
    for (p in region) endpoint[p]="port-" p
    while ((getline line < "endpoint-ids")>0) {
        if (split(line,pair," ")==2 && (pair[1] in region) && pair[2]~/^[0-9]+$/)
            endpoint[pair[1]]="id-" pair[2]
    }
    close("endpoint-ids")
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
            cost=merit[p]+((region[p] in used) ? 220 : 0)+((endpoint[p] in occupied) ? 500 : 0)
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
    speeds()
    for (k in active) {
        if (good[k]>0) {
            avg[k]=sum[k]/good[k]
            variance=sq[k]/good[k]-avg[k]*avg[k]
            jitter[k]=spread(variance)
        }
        penalty[k]=transfer[k]+0.35*jitter[k]+2500*fail[k]/(total[k]+3)+200*(streak[k]>3?3:streak[k])
    }
    if (mode=="plan") {plan();exit}
    for (p in valid) {
        k=key[p]; v=ms[p]
        if (good[k]>0) v=0.7*v+0.3*avg[k]
        print 200+v+penalty[k],valid[p]
    }
    for (p in key) if (key[p] in active)
        printf "%s\t%d\t%s\n",ts,ms[p]+0,key[p] >>"observations"
}
