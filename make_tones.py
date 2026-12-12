"""Render mono PCM assets with a shared oscillator and bounded peak."""
import math
import wave
from array import array
from pathlib import Path

def render(name, duration, pulses):
    samples = array('h',[0])*int(48000*duration)
    for start,length,hz,drive in pulses:
        for i in range(int(length*48000)):
            t=i/48000
            phase=math.tau*hz*t
            env=min(1,t/(.008 if drive<1 else .003),(length-t)/.035)
            carrier=math.sin(phase)+.15*math.sin(phase*2)
            if drive>1:
                carrier+=.25*math.sin(phase*3.04)
                env*=.78+.22*math.cos(math.tau*34*t)
            samples[round(start*48000)+i]=int(9500*env*math.tanh(carrier*drive))
    with wave.open(str(Path(__file__).parent/'tones'/(name+'.wav')),'wb') as w:
        w.setparams((1,2,48000,0,'NONE','NONE'))
        w.writeframes(samples.tobytes())

if __name__=='__main__':
    render('notice',.12,[(0,.12,880,.58)])
    render('warning',.35,[(0,.14,540,1.35),(.20,.15,540,1.35)])
    render('critical',.8,[(0,.8,146,3.5)])
    render('lost',1.5,[(i*.4,.30,185 if i%2==0 else 139,4.5) for i in range(4)])
    render('recovery',.25,[(0,.115,660,.62),(.115,.135,990,.62)])
