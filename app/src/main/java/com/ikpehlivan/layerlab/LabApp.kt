package com.ikpehlivan.layerlab

import android.app.Application
import com.ikpehlivan.layerlab.guard.Guards

class LabApp : Application() {
    override fun onCreate() {
        super.onCreate()
        Guards.boot(this)
    }
}
